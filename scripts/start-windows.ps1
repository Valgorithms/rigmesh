param(
    [string]$Listen = '0.0.0.0:45120',
    [int]$DiscoveryPort = 45121,
    [string]$Label = '',
    [switch]$Pair,
    [switch]$VerifyEncoders,
    [switch]$LiveHid,
    [switch]$SkipFirewall,
    [switch]$KeepExisting,
    [string]$CaptureSource = 'auto',
    [int]$StreamFps = 30,
    [int]$StreamBitrate = 4000,
    [switch]$NoAutoUpdate,
    [int]$UpdateIntervalSeconds = 300,
    [switch]$SkipStartupUpdate,
    [switch]$NoElevate
)

$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $NoElevate) {
    $fwdArgs = @('-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    foreach ($kv in $PSBoundParameters.GetEnumerator()) {
        if ($kv.Value -is [switch]) {
            if ($kv.Value.IsPresent) { $fwdArgs += "-$($kv.Key)" }
        } else {
            $fwdArgs += "-$($kv.Key)"
            $fwdArgs += [string]$kv.Value
        }
    }
    try {
        Write-Host 'Requesting Administrator privileges via UAC so Rigmesh can run elevated background operations...'
        $elev = Start-Process -FilePath 'powershell.exe' -ArgumentList $fwdArgs -Verb RunAs -PassThru -Wait
        exit $elev.ExitCode
    } catch {
        Write-Host "Warning: UAC elevation was cancelled or unavailable ($($_.Exception.Message)); continuing without Administrator privileges."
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
    Write-Host "Added Private firewall rule: $DisplayName ($Protocol $LocalPort)"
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

$RepoRoot = Split-Path -Parent $PSScriptRoot
$phpExe = Resolve-Php86
$phpDir = Split-Path -Parent $phpExe
if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $phpDir.TrimEnd('\') })) {
    $env:Path = "$phpDir;$env:Path"
}
$updateScript = Join-Path $RepoRoot 'scripts\update-windows.ps1'
$effectiveLabel = if ($Label -and $Label.Trim() -ne '') { $Label.Trim() } else { $env:COMPUTERNAME }

if (-not $NoAutoUpdate -and -not $SkipStartupUpdate -and (Test-Path $updateScript)) {
    try {
        Write-Host 'Checking for Rigmesh updates before starting...'
        & $updateScript -RepoDir $RepoRoot -PhpDir $phpDir -SkipTests -Quiet
    } catch {
        Write-Host "Startup update check skipped (offline or unavailable): $($_.Exception.Message)"
    }
}

if (-not $KeepExisting) {
    try {
        $existingServes = Get-CimInstance Win32_Process -Filter "Name='php.exe'" -ErrorAction SilentlyContinue | Where-Object {
            $_.CommandLine -and ($_.CommandLine -match 'rigmesh') -and ($_.CommandLine -match '\bserve\b')
        }
        foreach ($proc in $existingServes) {
            Write-Host "Stopping existing rigmesh serve process (PID $($proc.ProcessId))..."
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
        }
    } catch {
        Write-Host "Note: could not inspect existing rigmesh serve processes: $($_.Exception.Message)"
    }
}

if (-not $SkipFirewall) {
    $meshPort = 45120
    if ($Listen -match ':(\d+)$') {
        $meshPort = [int]$Matches[1]
    }
    $missingAdmin = $false
    foreach ($rule in @(
        @{ Name = "Rigmesh Mesh TCP $meshPort"; Proto = 'TCP'; Port = $meshPort },
        @{ Name = "Rigmesh Mesh UDP $meshPort"; Proto = 'UDP'; Port = $meshPort },
        @{ Name = "Rigmesh LAN Discovery UDP $DiscoveryPort"; Proto = 'UDP'; Port = $DiscoveryPort }
    )) {
        try {
            if (-not (Ensure-PrivateFirewallRule -DisplayName $rule.Name -Protocol $rule.Proto -LocalPort $rule.Port)) {
                $missingAdmin = $true
            }
        } catch {
            Write-Host "Note: could not check/create firewall rule '$($rule.Name)': $($_.Exception.Message)"
        }
    }
    if ($missingAdmin) {
        Write-Host 'Note: run PowerShell as Administrator once (or allow PHP when prompted) to add Private-network firewall rules.'
    }
}

$effectiveUpdateInterval = if ($NoAutoUpdate) { 0 } else { [Math]::Max(0, $UpdateIntervalSeconds) }
$cliArgs = @(
    (Join-Path $RepoRoot 'bin\rigmesh'),
    'serve',
    '--listen', $Listen,
    '--discovery-port', "$DiscoveryPort",
    '--label', $effectiveLabel,
    '--capture-source', $CaptureSource,
    '--stream-fps', "$StreamFps",
    '--stream-bitrate', "$StreamBitrate",
    '--auto-update-interval', "$effectiveUpdateInterval"
)
if ($Pair) {
    $cliArgs += '--pair'
}
if ($VerifyEncoders) {
    $cliArgs += '--verify-encoders'
}
if ($LiveHid) {
    $cliArgs += '--live-hid'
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

Push-Location $RepoRoot
try {
    while ($true) {
        Write-Host "Starting Rigmesh node '$effectiveLabel' on $Listen (LAN discovery UDP $DiscoveryPort, auto-update ${effectiveUpdateInterval}s, jit=$($jitArgs.Count -gt 0))..."
        & $phpExe @allArgs
        $serveExit = $LASTEXITCODE

        if ($serveExit -eq 75 -and -not $NoAutoUpdate) {
            Write-Host 'New Rigmesh release detected while idle; applying verified update and restarting...'
            $beforeRev = Get-RepoRevisionKey -Dir $RepoRoot
            if (Test-Path $updateScript) {
                try {
                    & $updateScript -RepoDir $RepoRoot -PhpDir $phpDir -SkipTests
                } catch {
                    Write-Host "Auto-update attempt failed (will retry later): $($_.Exception.Message)"
                }
            }
            $afterRev = Get-RepoRevisionKey -Dir $RepoRoot
            if ($beforeRev -eq $afterRev) {
                Write-Host 'Repository revision unchanged after update attempt; waiting 60s before restarting...'
                Start-Sleep -Seconds 60
            } else {
                Write-Host 'Updated successfully; restarting Rigmesh node...'
                Start-Sleep -Seconds 2
            }
            continue
        }

        if ($serveExit -eq 0) {
            break
        }
        throw "Rigmesh serve exited with code $serveExit."
    }
} finally {
    Pop-Location
}
