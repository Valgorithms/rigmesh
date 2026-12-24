param(
    [string]$Peer = '',
    [string]$Listen = '0.0.0.0:45120',
    [int]$DiscoveryPort = 45121,
    [string]$Label = '',
    [switch]$LiveHid,
    [switch]$DryRunHid,
    [switch]$NoOpen,
    [switch]$NoAutoUpdate,
    [switch]$SkipStartupUpdate,
    [switch]$KeepExisting,
    [switch]$Restart,
    [int]$UpdateIntervalSeconds = 300
)

$ErrorActionPreference = 'Stop'

$LogDir = Join-Path $env:LOCALAPPDATA 'Rigmesh'
$LogPath = Join-Path $LogDir 'desktop.log'
$StateDir = Join-Path $LogDir 'state'
$SessionPath = Join-Path $StateDir 'desktop-session.json'
$ProfileDir = Join-Path $LogDir 'webview-profile'

function Write-DesktopLog {
    param([Parameter(Mandatory)][string]$Message)
    try {
        if (-not (Test-Path $LogDir)) {
            New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
        }
        $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        Add-Content -Path $LogPath -Value "[$ts] $Message" -Encoding UTF8
    } catch {
    }
}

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

function Find-AppBrowser {
    $candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe'),
        (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'),
        (Join-Path $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe')
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) {
            return $c
        }
    }
    return $null
}

function Open-RigmeshAppWindow {
    param([Parameter(Mandatory)][string]$Url)
    $browser = Find-AppBrowser
    if ($browser) {
        if (-not (Test-Path $ProfileDir)) {
            New-Item -ItemType Directory -Path $ProfileDir -Force | Out-Null
        }
        $argString = "--app=`"$Url`" --user-data-dir=`"$ProfileDir`" --window-size=1280,820 --no-first-run --no-default-browser-check"
        Start-Process -FilePath $browser -ArgumentList $argString | Out-Null
        Write-DesktopLog "Opened app window via $browser"
    } else {
        Start-Process $Url | Out-Null
        Write-DesktopLog 'Opened desktop URL via default browser.'
    }
}

function Ensure-PrivateFirewallRule {
    param(
        [Parameter(Mandatory)][string]$DisplayName,
        [Parameter(Mandatory)][string]$Protocol,
        [Parameter(Mandatory)][int]$LocalPort
    )
    $existing = Get-NetFirewallRule -DisplayName $DisplayName -ErrorAction SilentlyContinue
    if ($existing) {
        return $true
    }
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        return $false
    }
    New-NetFirewallRule `
        -DisplayName $DisplayName `
        -Direction Inbound `
        -Action Allow `
        -Protocol $Protocol `
        -LocalPort $LocalPort `
        -Profile Private | Out-Null
    Write-DesktopLog "Added Private firewall rule: $DisplayName ($Protocol $LocalPort)"
    return $true
}

function Get-RepoRevisionKey {
    param([Parameter(Mandatory)][string]$Dir)
    $head = ''
    $tag = ''
    try { $head = (& git -C $Dir rev-parse HEAD 2>$null).Trim() } catch {}
    try { $tag = (& git -C $Dir tag --points-at HEAD --list 'v[0-9]*' --sort=-v:refname 2>$null | Select-Object -First 1) } catch {}
    return "$head|$tag"
}

function Build-DesktopUrl {
    param(
        [Parameter(Mandatory)][string]$BaseUrl,
        [string]$InitialPeer = ''
    )
    if ($InitialPeer -and $InitialPeer.Trim() -ne '') {
        $sep = if ($BaseUrl.Contains('?')) { '&' } else { '?' }
        return "$BaseUrl${sep}peer=$([uri]::EscapeDataString($InitialPeer.Trim()))"
    }
    return $BaseUrl
}

function Get-LocalRepoVersion {
    param([Parameter(Mandatory)][string]$Dir)
    try {
        $tag = (& git -C $Dir tag --points-at HEAD --list 'v[0-9]*' --sort=-v:refname 2>$null | Select-Object -First 1)
        if (-not $tag) {
            $tag = (& git -C $Dir describe --tags --abbrev=0 --match 'v[0-9]*' 2>$null | Select-Object -First 1)
        }
        if ($tag) {
            return ([string]$tag).Trim().TrimStart('v', 'V')
        }
    } catch {
    }
    return ''
}

function Get-LocalRepoHead {
    param([Parameter(Mandatory)][string]$Dir)
    try {
        $head = (& git -C $Dir rev-parse HEAD 2>$null)
        if ($LASTEXITCODE -eq 0 -and $head) {
            return ([string]$head).Trim()
        }
    } catch {
    }
    return ''
}

function Test-ExistingDesktopInstance {
    param(
        [string]$ExpectedVersion = '',
        [string]$ExpectedHead = ''
    )
    if (-not (Test-Path $SessionPath)) {
        return $null
    }
    try {
        $sess = Get-Content -Raw -Path $SessionPath | ConvertFrom-Json
        $port = [int]($sess.port)
        $token = [string]($sess.token)
        if ($port -lt 1 -or $port -gt 65535 -or -not $token) {
            return $null
        }
        $pingUrl = "http://127.0.0.1:$port/api/ping?token=$([uri]::EscapeDataString($token))"
        $resp = Invoke-WebRequest -Uri $pingUrl -TimeoutSec 2 -UseBasicParsing
        if ($resp.StatusCode -eq 200) {
            $body = $resp.Content | ConvertFrom-Json
            if ($body.ok -eq $true -and $body.schema -eq 'rigmesh.desktop.ping.v1') {
                $runningVersion = [string]($body.version)
                $runningHead = [string]($body.head)
                if ($ExpectedVersion -and $runningVersion -and $runningVersion -ne $ExpectedVersion) {
                    Write-DesktopLog "Running Rigmesh Desktop v$runningVersion is older than on-disk v$ExpectedVersion; restarting..."
                    return $null
                }
                if ($ExpectedHead -and $runningHead -and $runningHead -ne $ExpectedHead) {
                    Write-DesktopLog "Running Rigmesh Desktop commit $runningHead differs from on-disk $ExpectedHead; restarting..."
                    return $null
                }
                return [string]($sess.url)
            }
        }
    } catch {
        return $null
    }
    return $null
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$phpExe = Resolve-Php86
$phpDir = Split-Path -Parent $phpExe
if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $phpDir.TrimEnd('\') })) {
    $env:Path = "$phpDir;$env:Path"
}
$updateScript = Join-Path $RepoRoot 'scripts\update-windows.ps1'
$effectiveLabel = if ($Label -and $Label.Trim() -ne '') { $Label.Trim() } else { $env:COMPUTERNAME }

# Single-instance handoff (skipped on -Restart or when running version/commit differs from disk)
$diskVersion = Get-LocalRepoVersion -Dir $RepoRoot
$diskHead = Get-LocalRepoHead -Dir $RepoRoot
$existingUrl = if ($Restart) { $null } else { Test-ExistingDesktopInstance -ExpectedVersion $diskVersion -ExpectedHead $diskHead }
if ($existingUrl) {
    Write-DesktopLog 'Existing Rigmesh Desktop instance detected; focusing new app window.'
    if (-not $NoOpen) {
        Open-RigmeshAppWindow -Url (Build-DesktopUrl -BaseUrl $existingUrl -InitialPeer $Peer)
    }
    exit 0
}

if (-not $KeepExisting) {
    try {
        $existingProcs = Get-CimInstance Win32_Process -Filter "Name='php.exe'" -ErrorAction SilentlyContinue | Where-Object {
            $_.CommandLine -and ($_.CommandLine -match 'rigmesh') -and ($_.CommandLine -match '\b(serve|desktop)\b')
        }
        foreach ($proc in $existingProcs) {
            Write-DesktopLog "Stopping stale rigmesh process (PID $($proc.ProcessId))"
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
        }
    } catch {
        Write-DesktopLog "Note: could not inspect existing rigmesh processes: $($_.Exception.Message)"
    }
}

$meshPort = 45120
if ($Listen -match ':(\d+)$') {
    $meshPort = [int]$Matches[1]
}
foreach ($rule in @(
    @{ Name = "Rigmesh Mesh TCP $meshPort"; Proto = 'TCP'; Port = $meshPort },
    @{ Name = "Rigmesh Mesh UDP $meshPort"; Proto = 'UDP'; Port = $meshPort },
    @{ Name = "Rigmesh LAN Discovery UDP $DiscoveryPort"; Proto = 'UDP'; Port = $DiscoveryPort }
)) {
    try {
        Ensure-PrivateFirewallRule -DisplayName $rule.Name -Protocol $rule.Proto -LocalPort $rule.Port | Out-Null
    } catch {
        Write-DesktopLog "Firewall check skipped for '$($rule.Name)': $($_.Exception.Message)"
    }
}

if (-not $NoAutoUpdate -and -not $SkipStartupUpdate -and (Test-Path $updateScript)) {
    try {
        Write-DesktopLog 'Running silent startup update check...'
        & $updateScript -RepoDir $RepoRoot -PhpDir $phpDir -SkipTests -Quiet
    } catch {
        Write-DesktopLog "Startup update check skipped: $($_.Exception.Message)"
    }
}

$effectiveUpdateInterval = if ($NoAutoUpdate) { 0 } else { [Math]::Max(0, $UpdateIntervalSeconds) }
$lastUiPort = 0
$lastUiToken = ''
$windowOpened = $false

Push-Location $RepoRoot
try {
    while ($true) {
        $cliArgs = @(
            (Join-Path $RepoRoot 'bin\rigmesh'),
            'desktop',
            '--listen', $Listen,
            '--discovery-port', "$DiscoveryPort",
            '--label', $effectiveLabel,
            '--auto-update-interval', "$effectiveUpdateInterval"
        )
        if ($LiveHid) {
            $cliArgs += '--live-hid'
        } elseif ($DryRunHid) {
            $cliArgs += '--dry-run-hid'
        }
        if ($lastUiPort -gt 0 -and $lastUiToken -ne '') {
            $cliArgs += @('--ui-port', "$lastUiPort", '--ui-token', $lastUiToken)
        }

        $jitArgs = @()
        try {
            $probeOut = (& $phpExe -d 'opcache.enable_cli=1' -d 'opcache.jit=tracing' -d 'opcache.jit_buffer_size=64M' -r 'echo 1;' 2>$null)
            if ($LASTEXITCODE -eq 0 -and ([string]$probeOut).Trim() -eq '1') {
                $jitArgs = @('-d', 'opcache.enable_cli=1', '-d', 'opcache.jit=tracing', '-d', 'opcache.jit_buffer_size=64M')
            }
        } catch {
        }
        $allArgs = $jitArgs + $cliArgs

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $phpExe
        $escapedArgs = $allArgs | ForEach-Object {
            if ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
        }
        $psi.Arguments = ($escapedArgs -join ' ')
        $psi.WorkingDirectory = $RepoRoot
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $false

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi

        Write-DesktopLog "Starting Rigmesh Desktop backend ('$effectiveLabel' on $Listen, auto-update ${effectiveUpdateInterval}s, jit=$($jitArgs.Count -gt 0))..."
        if (-not $proc.Start()) {
            throw 'Failed to start Rigmesh Desktop backend process.'
        }
        try {
            $proc.PriorityClass = [System.Diagnostics.ProcessPriorityClass]::AboveNormal
        } catch {
        }

        while (-not $proc.StandardOutput.EndOfStream) {
            $line = $proc.StandardOutput.ReadLine()
            if ($null -eq $line) { break }
            Write-DesktopLog $line
            if ($line.StartsWith('{')) {
                try {
                    $msg = $line | ConvertFrom-Json
                    if ($msg.schema -eq 'rigmesh.desktop.ready.v1' -and $msg.url) {
                        $lastUiPort = [int]($msg.port)
                        $lastUiToken = [string]($msg.token)
                        if (-not $windowOpened -and -not $NoOpen) {
                            $windowOpened = $true
                            Open-RigmeshAppWindow -Url (Build-DesktopUrl -BaseUrl ([string]$msg.url) -InitialPeer $Peer)
                        }
                    }
                } catch {
                }
            }
        }

        $proc.WaitForExit()
        $exitCode = $proc.ExitCode
        $proc.Dispose()
        Write-DesktopLog "Rigmesh Desktop backend exited with code $exitCode."

        if ($exitCode -eq 75 -and -not $NoAutoUpdate) {
            Write-DesktopLog 'New release detected; running update-windows.ps1...'
            $beforeRev = Get-RepoRevisionKey -Dir $RepoRoot
            if (Test-Path $updateScript) {
                try {
                    & $updateScript -RepoDir $RepoRoot -PhpDir $phpDir -SkipTests
                } catch {
                    Write-DesktopLog "Auto-update attempt failed: $($_.Exception.Message)"
                }
            }
            $afterRev = Get-RepoRevisionKey -Dir $RepoRoot
            if ($beforeRev -eq $afterRev) {
                Write-DesktopLog 'Revision unchanged after update attempt; sleeping 60s before restarting...'
                Start-Sleep -Seconds 60
            } else {
                Write-DesktopLog 'Updated successfully; restarting Desktop backend with preserved UI session...'
                Start-Sleep -Seconds 2
            }
            continue
        }

        if ($exitCode -eq 0) {
            break
        }
        throw "Rigmesh Desktop exited with code $exitCode. Check $LogPath for details."
    }
} finally {
    Pop-Location
}
