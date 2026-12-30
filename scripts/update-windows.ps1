param(
    [string]$RepoDir = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path,
    [string]$PhpDir = 'C:\php86',
    [switch]$SkipTests,
    [switch]$IncludeVgpuIcd,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

function Invoke-Checked {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [string[]]$Arguments = @()
    )
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed ($LASTEXITCODE): $Exe $($Arguments -join ' ')"
    }
}

function Write-Log {
    param([Parameter(Mandatory)][string]$Message)
    if (-not $Quiet) {
        Write-Host $Message
    }
}

function Refresh-ComposerDeps {
    param([Parameter(Mandatory)][string]$Dir)
    Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $Dir 'composer.lock')
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $Dir 'vendor\valgorithms')
    Invoke-Checked composer @('--working-dir', $Dir, 'install', '--no-interaction') | Out-Host
}

function Repair-AutoUpdateTaskLauncher {
    $taskName = 'RigmeshAutoUpdate'
    try {
        $task = Get-ScheduledTask -TaskName $taskName -ErrorAction Stop
    } catch {
        return
    }

    $launcher = Join-Path $PSScriptRoot 'launch-update.vbs'
    $selfUpdateScript = Join-Path $PSScriptRoot 'update-windows.ps1'
    if (-not (Test-Path $launcher)) {
        return
    }

    foreach ($existingAction in @($task.Actions)) {
        if ($existingAction.Execute -ieq 'wscript.exe' -and
            $existingAction.Arguments -match 'launch-update\.vbs') {
            return
        }
    }

    foreach ($existingAction in @($task.Actions)) {
        if ($existingAction.Execute -notmatch '^(?:.*\\)?powershell(?:\.exe)?$') {
            continue
        }
        if ($existingAction.Arguments -notmatch '-File\s+"([^"]*update-windows\.ps1)"\s*(.*)$') {
            continue
        }
        $configuredScript = $Matches[1]
        $extraArgs = $Matches[2].Trim()
        if (-not [string]::Equals($configuredScript, $selfUpdateScript, [StringComparison]::OrdinalIgnoreCase)) {
            continue
        }

        $newArgs = "`"$launcher`""
        if ($extraArgs) {
            $newArgs += " $extraArgs"
        }
        try {
            $newAction = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument $newArgs -WorkingDirectory $RepoDir
            Set-ScheduledTask -TaskName $taskName -Action $newAction -ErrorAction Stop | Out-Null
            Write-Log "Updated scheduled task '$taskName' to launch hidden via wscript.exe."
        } catch {
            Write-Log "Could not update scheduled task '$taskName' launcher: $($_.Exception.Message)"
        }
        return
    }
}

if (Test-Path (Join-Path $PhpDir 'php.exe')) {
    $env:Path = "$PhpDir;$env:Path"
}

$statusDir = Join-Path $env:LOCALAPPDATA 'Rigmesh'
$statusPath = Join-Path $statusDir 'last-update.json'
$lockPath = Join-Path $statusDir 'update.lock'
$lockHandle = $null

$updatedGit = $false
$gitSkippedDirty = $false
$rolledBack = $false
$binariesUpdated = 0
$prevHead = ''
$currentHead = ''
$errorMessage = ''

try {
    if (-not (Test-Path $statusDir)) {
        New-Item -ItemType Directory -Path $statusDir -Force | Out-Null
    }
    try {
        $lockHandle = [System.IO.File]::Open($lockPath, [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    } catch {
        Write-Log 'Another Rigmesh update is already running; skipping.'
        exit 0
    }

    Repair-AutoUpdateTaskLauncher

    if (-not (Test-Path (Join-Path $RepoDir '.git'))) {
        throw "Repository directory '$RepoDir' does not contain a .git checkout."
    }

    $prevHead = (& git -C $RepoDir rev-parse HEAD).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to read current git HEAD.'
    }
    $currentHead = $prevHead

    $dirtyLines = & git -C $RepoDir status --porcelain --untracked-files=no --ignore-submodules=all
    if ($LASTEXITCODE -ne 0) {
        throw 'Unable to inspect git working tree status.'
    }

    if ($dirtyLines) {
        $gitSkippedDirty = $true
        Write-Log 'Working tree has tracked local changes; skipping git pull and checking prebuilt binaries only.'
    } else {
        Write-Log 'Fetching latest Rigmesh master and tags...'
        Invoke-Checked git @('-C', $RepoDir, 'fetch', 'origin', 'master', '--tags', '--force') | Out-Host
        $behindRaw = (& git -C $RepoDir rev-list --count 'HEAD..origin/master').Trim()
        if ($LASTEXITCODE -ne 0) {
            throw 'Failed to compare HEAD with origin/master.'
        }
        $behindCount = [int]$behindRaw
        if ($behindCount -gt 0) {
            Write-Log "Fast-forwarding $behindCount commit(s) on master..."
            Invoke-Checked git @('-C', $RepoDir, 'pull', '--ff-only', 'origin', 'master') | Out-Host
            $updatedGit = $true
            $currentHead = (& git -C $RepoDir rev-parse HEAD).Trim()
        } else {
            Write-Log 'Repository already up to date with origin/master.'
        }

        Write-Log 'Updating submodules and release tags...'
        Invoke-Checked git @('-C', $RepoDir, 'submodule', 'update', '--init', '--recursive') | Out-Host
        Invoke-Checked git @('-C', $RepoDir, 'submodule', 'foreach', '--recursive', 'git fetch --tags --force') | Out-Host

        if ($updatedGit) {
            Write-Log 'Refreshing Composer path-repository dependencies...'
            Refresh-ComposerDeps -Dir $RepoDir
        }
    }

    if (-not (Test-Path (Join-Path $RepoDir 'components\rigmesh-env\composer.json'))) {
        Write-Log 'Initializing missing submodules...'
        Invoke-Checked git @('-C', $RepoDir, 'submodule', 'update', '--init', '--recursive') | Out-Host
    }

    if (-not (Test-Path (Join-Path $RepoDir 'vendor\autoload.php'))) {
        Write-Log 'Installing missing Composer dependencies...'
        Refresh-ComposerDeps -Dir $RepoDir
    }

    Write-Log 'Checking prebuilt native binaries...'
    $binArgs = @( (Join-Path $RepoDir 'bin\rigmesh'), 'update-binaries' )
    if ($IncludeVgpuIcd) {
        $binArgs += '--include-vgpu'
    }
    $binJsonRaw = (& php @binArgs) -join "`n"
    if ($LASTEXITCODE -ne 0) {
        throw 'bin/rigmesh update-binaries failed.'
    }
    $binReport = $binJsonRaw | ConvertFrom-Json
    $binariesUpdated = [int]($binReport.updated_count)
    Write-Log ("Native binaries updated: $binariesUpdated")

    Write-Log 'Running post-update health checks...'
    $doctorOk = $true
    & php (Join-Path $RepoDir 'bin\rigmesh') doctor | Out-Null
    if ($LASTEXITCODE -ne 0) {
        $doctorOk = $false
    }

    $testsOk = $true
    if (-not $SkipTests) {
        & composer --working-dir $RepoDir test | Out-Host
        if ($LASTEXITCODE -ne 0) {
            $testsOk = $false
        }
    }

    if (-not $doctorOk -or -not $testsOk) {
        $reason = if (-not $doctorOk) { 'bin/rigmesh doctor failed' } else { 'composer test failed' }
        if ($updatedGit -and $prevHead) {
            Write-Log "Health check failed ($reason); rolling back to $prevHead..."
            Invoke-Checked git @('-C', $RepoDir, 'reset', '--hard', $prevHead) | Out-Host
            Invoke-Checked git @('-C', $RepoDir, 'submodule', 'update', '--init', '--recursive') | Out-Host
            Refresh-ComposerDeps -Dir $RepoDir
            $currentHead = $prevHead
            $rolledBack = $true
        }
        throw "Post-update health check failed ($reason)."
    }

    Write-Log 'Rigmesh update complete.'
} catch {
    $errorMessage = $_.Exception.Message
    Write-Error $errorMessage
    exit 1
} finally {
    if ($null -ne $lockHandle) {
        $lockHandle.Dispose()
    }
    Remove-Item -Force -ErrorAction SilentlyContinue $lockPath

    try {
        if (-not (Test-Path $statusDir)) {
            New-Item -ItemType Directory -Path $statusDir -Force | Out-Null
        }
        $payload = [ordered]@{
            timestamp_utc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            updated_git = $updatedGit
            git_skipped_dirty = $gitSkippedDirty
            head = $currentHead
            rolled_back = $rolledBack
            binaries_updated = $binariesUpdated
            ok = ($errorMessage -eq '')
        }
        if ($errorMessage -ne '') {
            $payload['error'] = $errorMessage
        }
        $payload | ConvertTo-Json -Depth 4 | Set-Content -Path $statusPath -Encoding UTF8
    } catch {
    }
}
