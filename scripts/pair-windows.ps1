param(
    [string]$Target = '',
    [string]$Pin = '',
    [int]$DiscoveryPort = 45121,
    [string]$Label = '',
    [switch]$SkipProbe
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
$effectiveLabel = if ($Label -and $Label.Trim() -ne '') { $Label.Trim() } else { $env:COMPUTERNAME }
$rigmeshBin = Join-Path $RepoRoot 'bin\rigmesh'

$pairArgs = @(
    $rigmeshBin,
    'pair-lan',
    '--join',
    '--port', "$DiscoveryPort",
    '--label', $effectiveLabel
)
if ($Target -and $Target.Trim() -ne '') {
    $pairArgs += @('--target', $Target.Trim())
}
if ($Pin -and $Pin.Trim() -ne '') {
    $pairArgs += @('--pin', $Pin.Trim())
}

Write-Host "Scanning LAN for Rigmesh hosts (discovery UDP $DiscoveryPort)..."
Push-Location $RepoRoot
try {
    & $phpExe @pairArgs
    if ($LASTEXITCODE -ne 0) {
        throw "LAN pairing failed with exit code $LASTEXITCODE."
    }

    if (-not $SkipProbe) {
        Write-Host "`nRunning mesh-probe to verify encrypted connectivity..."
        & $phpExe $rigmeshBin 'mesh-probe'
        if ($LASTEXITCODE -ne 0) {
            throw "mesh-probe failed with exit code $LASTEXITCODE."
        }
    }
} finally {
    Pop-Location
}
