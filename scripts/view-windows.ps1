param(
    [string]$Peer = '',
    [int]$Port = 0,
    [int]$Width = 1280,
    [int]$Height = 720,
    [int]$Fps = 30,
    [int]$Bitrate = 4000,
    [switch]$NoOpen,
    [switch]$NoAutoUpdate
)

$ErrorActionPreference = 'Stop'

function Resolve-Php86 {
    foreach ($candidate in @(
        'C:\php86\php.exe',
        (Get-Command php -ErrorAction SilentlyContinue).Source
    )) {
        if ($candidate -and (Test-Path $candidate)) {
            $verRaw = (& $candidate -r 'echo PHP_VERSION;' 2>$null)
            if ($LASTEXITCODE -eq 0 -and $verRaw -match '^(\d+)\.(\d+)\.') {
                $major = [int]$Matches[1]
                $minor = [int]$Matches[2]
                if ($major -gt 8 -or ($major -eq 8 -and $minor -ge 6)) {
                    return $candidate
                }
            }
        }
    }
    throw 'PHP 8.6+ was not found. Run scripts\install-windows.ps1 first.'
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$phpExe = Resolve-Php86
$phpDir = Split-Path -Parent $phpExe
$updateScript = Join-Path $RepoRoot 'scripts\update-windows.ps1'

if (-not $NoAutoUpdate -and (Test-Path $updateScript)) {
    try {
        & $updateScript -RepoDir $RepoRoot -PhpDir $phpDir -SkipTests -Quiet
    } catch {
        Write-Host "Startup update check skipped (offline or unavailable): $($_.Exception.Message)"
    }
}

$cliPath = Join-Path $RepoRoot 'bin\rigmesh'

$cliArgs = @(
    $cliPath,
    'view',
    '--port', "$Port",
    '--width', "$Width",
    '--height', "$Height",
    '--fps', "$Fps",
    '--bitrate', "$Bitrate"
)
if ($Peer -and $Peer.Trim() -ne '') {
    $cliArgs += @('--peer', $Peer.Trim())
}

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $phpExe
$escapedArgs = $cliArgs | ForEach-Object {
    if ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
}
$psi.Arguments = ($escapedArgs -join ' ')
$psi.WorkingDirectory = $RepoRoot
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $false

$proc = New-Object System.Diagnostics.Process
$proc.StartInfo = $psi

function Open-RigmeshViewerWindow {
    param([Parameter(Mandatory)][string]$Url)
    $profileDir = Join-Path $env:LOCALAPPDATA 'Rigmesh\webview-profile'
    $candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'),
        (Join-Path $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe')
    )
    foreach ($browser in $candidates) {
        if ($browser -and (Test-Path $browser)) {
            if (-not (Test-Path $profileDir)) {
                New-Item -ItemType Directory -Path $profileDir -Force | Out-Null
            }
            $argString = "--app=`"$Url`" --user-data-dir=`"$profileDir`" --window-size=1280,760 --no-first-run --no-default-browser-check"
            Start-Process -FilePath $browser -ArgumentList $argString | Out-Null
            return
        }
    }
    Start-Process $Url | Out-Null
}

try {
    if (-not $proc.Start()) {
        throw 'Failed to start Rigmesh viewer process.'
    }
    $opened = $false
    while (-not $proc.StandardOutput.EndOfStream) {
        $line = $proc.StandardOutput.ReadLine()
        if ($null -eq $line) { break }
        Write-Host $line
        if (-not $opened -and $line.StartsWith('{')) {
            try {
                $msg = $line | ConvertFrom-Json
                if ($msg.schema -eq 'rigmesh.viewer.ready.v1' -and $msg.url) {
                    $opened = $true
                    if (-not $NoOpen) {
                        Write-Host "Opening Rigmesh viewer: $($msg.url)"
                        Open-RigmeshViewerWindow -Url ([string]$msg.url)
                    }
                }
            } catch {
                # Ignore non-JSON lines.
            }
        }
    }
    $proc.WaitForExit()
} finally {
    if ($proc -and -not $proc.HasExited) {
        try {
            $proc.Kill()
        } catch {
            # Ignore if process already exited.
        }
    }
    if ($proc) {
        $proc.Dispose()
    }
}
