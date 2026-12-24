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
    [int]$StreamBitrate = 4000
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

$RepoRoot = Split-Path -Parent $PSScriptRoot
$phpExe = Resolve-Php86
$effectiveLabel = if ($Label -and $Label.Trim() -ne '') { $Label.Trim() } else { $env:COMPUTERNAME }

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

$cliArgs = @(
    (Join-Path $RepoRoot 'bin\rigmesh'),
    'serve',
    '--listen', $Listen,
    '--discovery-port', "$DiscoveryPort",
    '--label', $effectiveLabel,
    '--capture-source', $CaptureSource,
    '--stream-fps', "$StreamFps",
    '--stream-bitrate', "$StreamBitrate"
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

Write-Host "Starting Rigmesh node '$effectiveLabel' on $Listen (LAN discovery UDP $DiscoveryPort)..."
Push-Location $RepoRoot
try {
    & $phpExe @cliArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Rigmesh serve exited with code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}
