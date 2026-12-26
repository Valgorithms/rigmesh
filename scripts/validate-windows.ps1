param(
    [switch]$BenchEncoders,
    [switch]$LiveHid,
    [switch]$SkipHidBuild,
    [switch]$SkipHidDownload,
    [string]$HidReleaseRepo = 'Valgorithms/rigmesh-peripherals',
    [switch]$SkipTunBuild,
    [switch]$SkipTunDownload,
    [string]$TunReleaseRepo = 'Valgorithms/rigmesh-network',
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

if (-not (Test-Path $hidExe) -and -not $SkipHidDownload) {
    Write-Host "Checking $HidReleaseRepo latest release for prebuilt rigmesh_hid_bridge.exe..."
    try {
        $headers = @{ 'User-Agent' = 'rigmesh-validate-windows' }
        $apiHeaders = @{ 'User-Agent' = 'rigmesh-validate-windows' }
        $ghTok = if ($env:GITHUB_TOKEN) { $env:GITHUB_TOKEN } elseif ($env:GH_TOKEN) { $env:GH_TOKEN } else { '' }
        if ($ghTok) { $apiHeaders['Authorization'] = "Bearer $ghTok" }
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$HidReleaseRepo/releases/latest" -Headers $apiHeaders -TimeoutSec 20
        $exeAsset = $release.assets | Where-Object { $_.name -like 'rigmesh-hid-bridge-*-windows-x86_64.exe' } | Select-Object -First 1
        $sumsAsset = $release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1

        if ($null -eq $exeAsset -or $null -eq $sumsAsset) {
            Write-Host "No prebuilt Windows HID bridge asset found in $($release.tag_name); continuing without it."
        } else {
            $tmpExe = Join-Path $env:TEMP ("rigmesh-hid-" + [guid]::NewGuid().ToString('N') + '.exe')
            $tmpSums = Join-Path $env:TEMP ("rigmesh-hid-sums-" + [guid]::NewGuid().ToString('N') + '.txt')
            try {
                Invoke-WebRequest -Uri $sumsAsset.browser_download_url -Headers $headers -OutFile $tmpSums -UseBasicParsing
                $sumsLines = Get-Content -Path $tmpSums
                $expectedLine = $sumsLines | Where-Object { $_ -match ("\s+\*?" + [regex]::Escape($exeAsset.name) + "$") } | Select-Object -First 1
                if (-not $expectedLine) {
                    throw "SHA256SUMS.txt missing checksum entry for $($exeAsset.name)."
                }
                $expectedSha = ($expectedLine -split '\s+')[0].Trim().ToLowerInvariant()

                Write-Host "Downloading $($exeAsset.name) from $($release.tag_name)..."
                Invoke-WebRequest -Uri $exeAsset.browser_download_url -Headers $headers -OutFile $tmpExe -UseBasicParsing
                $actualSha = (Get-FileHash -Algorithm SHA256 -Path $tmpExe).Hash.ToLowerInvariant()
                if ($actualSha -ne $expectedSha) {
                    throw "SHA-256 verification failed for $($exeAsset.name) (expected $expectedSha, got $actualSha)."
                }

                $destDir = Split-Path -Parent $hidExe
                if (-not (Test-Path $destDir)) {
                    New-Item -ItemType Directory -Path $destDir -Force | Out-Null
                }
                Move-Item -Path $tmpExe -Destination $hidExe -Force
                Write-Host "Verified SHA-256 and installed $hidExe"
                Invoke-Checked $hidExe @('--dry-run', '--self-test') | Out-Host
            } finally {
                Remove-Item -Force $tmpExe -ErrorAction SilentlyContinue
                Remove-Item -Force $tmpSums -ErrorAction SilentlyContinue
            }
        }
    } catch {
        Write-Host "Warning: Could not download prebuilt HID bridge ($($_.Exception.Message)); continuing without it."
    }
}

$tunDir = Join-Path $PSScriptRoot '..\components\rigmesh-network\native\tun_bridge'
$tunBuild = Join-Path $tunDir 'build'
$tunExe = Join-Path $tunBuild 'Release\rigmesh_tun_bridge.exe'

if (-not $SkipTunBuild -and (Test-Path $tunDir) -and (Test-CommandExists 'cmake')) {
    Write-Host 'Building native C11 TUN bridge (Release)...'
    Invoke-Checked cmake @('-S', $tunDir, '-B', $tunBuild) | Out-Host
    Invoke-Checked cmake @('--build', $tunBuild, '--config', 'Release') | Out-Host
    Invoke-Checked ctest @('--test-dir', $tunBuild, '-C', 'Release', '--output-on-failure', '-V') | Out-Host
}

if (-not (Test-Path $tunExe) -and -not $SkipTunDownload) {
    Write-Host "Checking $TunReleaseRepo latest release for prebuilt rigmesh_tun_bridge.exe..."
    try {
        $headers = @{ 'User-Agent' = 'rigmesh-validate-windows' }
        $apiHeaders = @{ 'User-Agent' = 'rigmesh-validate-windows' }
        $ghTok = if ($env:GITHUB_TOKEN) { $env:GITHUB_TOKEN } elseif ($env:GH_TOKEN) { $env:GH_TOKEN } else { '' }
        if ($ghTok) { $apiHeaders['Authorization'] = "Bearer $ghTok" }
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$TunReleaseRepo/releases/latest" -Headers $apiHeaders -TimeoutSec 20
        $exeAsset = $release.assets | Where-Object { $_.name -like 'rigmesh-tun-bridge-*-windows-x86_64.exe' } | Select-Object -First 1
        $sumsAsset = $release.assets | Where-Object { $_.name -eq 'SHA256SUMS.txt' } | Select-Object -First 1

        if ($null -eq $exeAsset -or $null -eq $sumsAsset) {
            Write-Host "No prebuilt Windows TUN bridge asset found in $($release.tag_name); continuing without it."
        } else {
            $tmpExe = Join-Path $env:TEMP ("rigmesh-tun-" + [guid]::NewGuid().ToString('N') + '.exe')
            $tmpSums = Join-Path $env:TEMP ("rigmesh-tun-sums-" + [guid]::NewGuid().ToString('N') + '.txt')
            try {
                Invoke-WebRequest -Uri $sumsAsset.browser_download_url -Headers $headers -OutFile $tmpSums -UseBasicParsing
                $sumsLines = Get-Content -Path $tmpSums
                $expectedLine = $sumsLines | Where-Object { $_ -match ("\s+\*?" + [regex]::Escape($exeAsset.name) + "$") } | Select-Object -First 1
                if (-not $expectedLine) {
                    throw "SHA256SUMS.txt missing checksum entry for $($exeAsset.name)."
                }
                $expectedSha = ($expectedLine -split '\s+')[0].Trim().ToLowerInvariant()

                Write-Host "Downloading $($exeAsset.name) from $($release.tag_name)..."
                Invoke-WebRequest -Uri $exeAsset.browser_download_url -Headers $headers -OutFile $tmpExe -UseBasicParsing
                $actualSha = (Get-FileHash -Algorithm SHA256 -Path $tmpExe).Hash.ToLowerInvariant()
                if ($actualSha -ne $expectedSha) {
                    throw "SHA-256 verification failed for $($exeAsset.name) (expected $expectedSha, got $actualSha)."
                }

                $destDir = Split-Path -Parent $tunExe
                if (-not (Test-Path $destDir)) {
                    New-Item -ItemType Directory -Path $destDir -Force | Out-Null
                }
                Move-Item -Path $tmpExe -Destination $tunExe -Force
                Write-Host "Verified SHA-256 and installed $tunExe"
                Invoke-Checked $tunExe @('--self-test') | Out-Host
            } finally {
                Remove-Item -Force $tmpExe -ErrorAction SilentlyContinue
                Remove-Item -Force $tmpSums -ErrorAction SilentlyContinue
            }
        }
    } catch {
        Write-Host "Warning: Could not download prebuilt TUN bridge ($($_.Exception.Message)); continuing without it."
    }
}

$phpArgs = @('bin/rigmesh', 'validate-hardware', '--samples', "$Samples")
if ($BenchEncoders) { $phpArgs += '--bench-encoders' }
if ($LiveHid) { $phpArgs += '--live-hid' }
if (Test-Path $hidExe) { $phpArgs += @('--hid-bin', $hidExe) }
if (Test-Path $tunExe) { $phpArgs += @('--tun-bin', $tunExe) }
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
