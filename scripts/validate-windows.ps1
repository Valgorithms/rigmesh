param(
    [switch]$BenchEncoders,
    [switch]$LiveHid,
    [switch]$SkipHidBuild,
    [string]$StunServer = '',
    [string]$StunServer2 = '',
    [string]$UdpPeer = '',
    [string]$RelayServer = '',
    [int]$Samples = 10,
    [string]$OutFile = ''
)

$ErrorActionPreference = 'Stop'

function Test-CommandExists {
    param([Parameter(Mandatory)][string]$Name)
    return ($null -ne (Get-Command $Name -ErrorAction SilentlyContinue))
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [Parameter(Mandatory)][string[]]$Arguments
    )
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed ($LASTEXITCODE): $Exe $($Arguments -join ' ')"
    }
}

Write-Host '=== Rigmesh Windows Hardware & WAN Validation ==='
foreach ($tool in @('php', 'composer')) {
    if (-not (Test-CommandExists $tool)) {
        throw "Required tool '$tool' not found on PATH."
    }
}
Write-Host ("PHP:     " + (& php -r 'echo PHP_VERSION;'))
Write-Host ("CMake:   " + $(if (Test-CommandExists 'cmake') { 'found' } else { 'missing (optional for HID build)' }))
Write-Host ("ffmpeg:  " + $(if (Test-CommandExists 'ffmpeg') { 'found' } else { 'missing (optional for GPU encode bench)' }))

$hidDir = Join-Path $PSScriptRoot '..\components\rigmesh-peripherals\native\hid_bridge'
$hidBuild = Join-Path $hidDir 'build'
$hidExe = Join-Path $hidBuild 'Release\rigmesh_hid_bridge.exe'

if (-not $SkipHidBuild -and (Test-Path $hidDir) -and (Test-CommandExists 'cmake')) {
    Write-Host 'Building native C11 HID bridge (Release)...'
    Invoke-Checked cmake @('-S', $hidDir, '-B', $hidBuild) | Out-Host
    Invoke-Checked cmake @('--build', $hidBuild, '--config', 'Release') | Out-Host
    Invoke-Checked ctest @('--test-dir', $hidBuild, '-C', 'Release', '--output-on-failure', '-V') | Out-Host
}

$phpArgs = @('bin/rigmesh', 'validate-hardware', '--samples', "$Samples")
if ($BenchEncoders) { $phpArgs += '--bench-encoders' }
if ($LiveHid) { $phpArgs += '--live-hid' }
if (Test-Path $hidExe) { $phpArgs += @('--hid-bin', $hidExe) }
if ($StunServer) { $phpArgs += @('--stun', $StunServer) }
if ($StunServer2) { $phpArgs += @('--stun2', $StunServer2) }
if ($UdpPeer) { $phpArgs += @('--udp-peer', $UdpPeer) }
if ($RelayServer) { $phpArgs += @('--relay', $RelayServer) }

$tempOut = if ($OutFile) { $OutFile } else { Join-Path $env:TEMP ("rigmesh-validation-" + [guid]::NewGuid().ToString('N') + '.json') }
$phpArgs += @('--out', $tempOut)

Invoke-Checked php $phpArgs | Out-Host

$report = Get-Content -Raw -Path $tempOut | ConvertFrom-Json
Write-Host ''
Write-Host ("Environment: {0} | PHP: {1} | Public WAN tested: {2}" -f $report.os_env, $report.php_version, $report.wan.public_wan_tested)
$report.checklist | Format-Table -AutoSize id, status, provenance, label

if ($OutFile) {
    Write-Host "Saved sanitized report to $OutFile"
} else {
    Remove-Item -Force $tempOut -ErrorAction SilentlyContinue
}
