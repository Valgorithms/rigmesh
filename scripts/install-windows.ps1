param(
    [string]$InstallDir = (Join-Path $env:USERPROFILE 'rigmesh'),
    [string]$PhpDir = 'C:\php86',
    [string]$RepoUrl = 'https://github.com/Valgorithms/rigmesh.git',
    [switch]$EnableAutoUpdateTask,
    [switch]$DisableAutoUpdateTask,
    [switch]$DisableElevatedWorkerTask,
    [switch]$NoElevate,
    [int]$UpdateIntervalMinutes = 15,
    [int]$UpdateIntervalHours = 0,
    [switch]$IncludeVgpuIcd,
    [switch]$VerifyCapabilities,
    [switch]$NoShortcuts,
    [switch]$SkipFfmpeg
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

function Add-UserPathEntry {
    param([Parameter(Mandatory)][string]$Entry)
    $current = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $current) {
        $current = ''
    }
    $parts = $current -split ';' | Where-Object { $_ -ne '' }
    if (-not ($parts | Where-Object { $_.TrimEnd('\') -ieq $Entry.TrimEnd('\') })) {
        $updated = if ($current -ne '') { "$Entry;$current" } else { $Entry }
        [Environment]::SetEnvironmentVariable('Path', $updated, 'User')
    }
    if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $Entry.TrimEnd('\') })) {
        $env:Path = "$Entry;$env:Path"
    }
}

function Ensure-Php86 {
    param([Parameter(Mandatory)][string]$TargetDir)

    $phpExe = Join-Path $TargetDir 'php.exe'
    $candidate = if (Test-Path $phpExe) { $phpExe } else { (Get-Command php -ErrorAction SilentlyContinue).Source }
    if ($candidate) {
        $verRaw = (& $candidate -r 'echo PHP_VERSION;' 2>$null)
        if ($LASTEXITCODE -eq 0 -and $verRaw -match '^(\d+)\.(\d+)\.') {
            $major = [int]$Matches[1]
            $minor = [int]$Matches[2]
            if ($major -gt 8 -or ($major -eq 8 -and $minor -ge 6)) {
                Write-Host "Using existing PHP $verRaw at $candidate"
                $candidateDir = Split-Path -Parent $candidate
                Add-UserPathEntry -Entry $candidateDir
                return $candidate
            }
        }
    }

    Write-Host "Installing PHP 8.6.1 into $TargetDir..."
    if (-not (Test-Path $TargetDir)) {
        New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
    }

    $tmpVc = Join-Path $env:TEMP ('vc_redist-' + [guid]::NewGuid().ToString('N') + '.exe')
    $tmpZip = Join-Path $env:TEMP ('php86-' + [guid]::NewGuid().ToString('N') + '.zip')
    try {
        try {
            Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vc_redist.x64.exe' -OutFile $tmpVc -UseBasicParsing
            Start-Process -FilePath $tmpVc -ArgumentList '/install', '/quiet', '/norestart' -Wait
        } catch {
            Write-Host "Warning: VC++ Redistributable install skipped ($($_.Exception.Message))."
        }

        $downloaded = $false
        foreach ($url in @(
            'https://windows.php.net/downloads/releases/php-8.6.1-nts-Win32-vs18-x64.zip',
            'https://windows.php.net/downloads/releases/archives/php-8.6.1-nts-Win32-vs18-x64.zip'
        )) {
            try {
                Invoke-WebRequest -Uri $url -OutFile $tmpZip -UseBasicParsing
                $downloaded = $true
                break
            } catch {
                Write-Host "PHP download URL unavailable, trying fallback..."
            }
        }
        if (-not $downloaded) {
            throw 'Failed to download PHP 8.6.1 x64 zip from windows.php.net.'
        }

        Expand-Archive -Path $tmpZip -DestinationPath $TargetDir -Force
    } finally {
        Remove-Item -Force -ErrorAction SilentlyContinue $tmpVc
        Remove-Item -Force -ErrorAction SilentlyContinue $tmpZip
    }

    $ini = Join-Path $TargetDir 'php.ini'
    $iniDev = Join-Path $TargetDir 'php.ini-development'
    if (-not (Test-Path $ini) -and (Test-Path $iniDev)) {
        Copy-Item -Path $iniDev -Destination $ini -Force
    }
    if (Test-Path $ini) {
        $content = Get-Content -Raw -Path $ini
        $content = $content -replace ';?\s*extension_dir\s*=\s*"ext"', 'extension_dir = "ext"'
        foreach ($ext in @('curl', 'mbstring', 'openssl', 'sockets', 'sodium', 'zip')) {
            $pattern = ';?\s*extension\s*=\s*' + [regex]::Escape($ext)
            $content = [regex]::Replace($content, $pattern, "extension=$ext")
        }
        Set-Content -Path $ini -Value $content -Encoding ASCII
    }

    Add-UserPathEntry -Entry $TargetDir
    Write-Host ("Installed PHP " + (& $phpExe -r 'echo PHP_VERSION;'))
    return $phpExe
}

function Ensure-Composer {
    param(
        [Parameter(Mandatory)][string]$PhpExe,
        [Parameter(Mandatory)][string]$TargetDir
    )
    if ($null -ne (Get-Command composer -ErrorAction SilentlyContinue)) {
        Write-Host 'Composer already available on PATH.'
        return
    }

    Write-Host "Installing Composer into $TargetDir..."
    $setupPath = Join-Path $env:TEMP ('composer-setup-' + [guid]::NewGuid().ToString('N') + '.php')
    try {
        Invoke-WebRequest -Uri 'https://getcomposer.org/installer' -OutFile $setupPath -UseBasicParsing
        Invoke-Checked $PhpExe @($setupPath, "--install-dir=$TargetDir", '--filename=composer.phar') | Out-Host
    } finally {
        Remove-Item -Force -ErrorAction SilentlyContinue $setupPath
    }

    $batPath = Join-Path $TargetDir 'composer.bat'
    "@ECHO OFF`r`n`"$PhpExe`" `"%~dp0composer.phar`" %*`r`n" | Set-Content -Path $batPath -Encoding ASCII
}

function Ensure-Ffmpeg {
    param([Parameter(Mandatory)][string]$TargetDir)

    $candidates = @(
        (Get-Command ffmpeg -ErrorAction SilentlyContinue).Source,
        (Join-Path $TargetDir 'ffmpeg.exe')
    )
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path $candidate)) {
            & $candidate -version *> $null
            if ($LASTEXITCODE -eq 0) {
                Write-Host "Using existing ffmpeg at $candidate"
                return $false
            }
        }
    }

    if (-not (Test-Path $TargetDir)) {
        New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
    }

    $assetName = 'ffmpeg-master-latest-win64-gpl.zip'
    $checksumsUrl = 'https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/checksums.sha256'
    $zipUrl = "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/$assetName"
    $tmpRoot = Join-Path $env:TEMP ('rigmesh-ffmpeg-' + [guid]::NewGuid().ToString('N'))
    $tmpChecksums = Join-Path $tmpRoot 'checksums.sha256'
    $tmpZip = Join-Path $tmpRoot $assetName
    $extractDir = Join-Path $tmpRoot 'extract'
    $targetFfmpeg = Join-Path $TargetDir 'ffmpeg.exe'

    $prevProgress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        New-Item -ItemType Directory -Path $tmpRoot -Force | Out-Null
        Write-Host 'Downloading FFmpeg checksums for SHA-256 verification...'
        Invoke-WebRequest -Uri $checksumsUrl -OutFile $tmpChecksums -UseBasicParsing
        $expectedHash = ''
        foreach ($line in (Get-Content -Path $tmpChecksums)) {
            if ($line -match ('^([0-9a-fA-F]{64})\s+\*?' + [regex]::Escape($assetName) + '$')) {
                $expectedHash = $Matches[1].ToLowerInvariant()
                break
            }
        }
        if (-not $expectedHash) {
            throw "Could not find SHA-256 checksum for $assetName in checksums.sha256."
        }

        Write-Host "Downloading $assetName (this may take a minute)..."
        Invoke-WebRequest -Uri $zipUrl -OutFile $tmpZip -UseBasicParsing
        $actualHash = (Get-FileHash -Path $tmpZip -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "FFmpeg SHA-256 verification failed (expected $expectedHash, got $actualHash)."
        }

        Write-Host 'Verified SHA-256; extracting ffmpeg.exe...'
        Expand-Archive -Path $tmpZip -DestinationPath $extractDir -Force
        $foundExe = Get-ChildItem -Path $extractDir -Recurse -Filter 'ffmpeg.exe' | Where-Object { $_.Directory.Name -ieq 'bin' } | Select-Object -First 1
        if (-not $foundExe) {
            throw "Extracted archive did not contain bin\\ffmpeg.exe."
        }
        Copy-Item -Path $foundExe.FullName -Destination $targetFfmpeg -Force
        & $targetFfmpeg -version *> $null
        if ($LASTEXITCODE -ne 0) {
            throw "Installed ffmpeg at $targetFfmpeg failed verification."
        }
        Add-UserPathEntry -Entry $TargetDir
        Write-Host "Installed verified ffmpeg to $targetFfmpeg"
        return $true
    } finally {
        $ProgressPreference = $prevProgress
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpRoot
    }
}

Write-Host '=== Rigmesh Windows Installer ==='
if ($null -eq (Get-Command git -ErrorAction SilentlyContinue)) {
    throw 'git is required on PATH before running install-windows.ps1.'
}

$phpExe = Ensure-Php86 -TargetDir $PhpDir
Ensure-Composer -PhpExe $phpExe -TargetDir $PhpDir
$installedFfmpeg = if (-not $SkipFfmpeg) { Ensure-Ffmpeg -TargetDir $PhpDir } else { $false }

if (-not (Test-Path (Join-Path $InstallDir '.git'))) {
    $parentDir = Split-Path -Parent $InstallDir
    if ($parentDir -and -not (Test-Path $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    Write-Host "Cloning $RepoUrl into $InstallDir..."
    Invoke-Checked git @('clone', '--recursive', $RepoUrl, $InstallDir) | Out-Host
} else {
    Write-Host "Existing checkout found at $InstallDir; updating..."
}

$updateScript = Join-Path $InstallDir 'scripts\update-windows.ps1'
if (-not (Test-Path $updateScript)) {
    throw "Expected update script not found at $updateScript."
}

$updateParams = @{
    RepoDir = $InstallDir
    PhpDir = $PhpDir
}
if ($IncludeVgpuIcd) {
    $updateParams['IncludeVgpuIcd'] = $true
}
& $updateScript @updateParams

if (-not $DisableAutoUpdateTask) {
    $effectiveMinutes = if ($UpdateIntervalHours -gt 0) {
        $UpdateIntervalHours * 60
    } else {
        [Math]::Max(5, $UpdateIntervalMinutes)
    }
    $updateLauncher = Join-Path $InstallDir 'scripts\launch-update.vbs'
    if (-not (Test-Path $updateLauncher)) {
        throw "Expected update launcher not found at $updateLauncher."
    }
    $taskArgs = "`"$updateLauncher`" -RepoDir `"$InstallDir`" -PhpDir `"$PhpDir`" -SkipTests -Quiet"
    if ($IncludeVgpuIcd) {
        $taskArgs += ' -IncludeVgpuIcd'
    }
    # Launch through wscript.exe with a hidden window style so Windows Terminal
    # never opens a visible console window for the recurring update check.
    $action = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument $taskArgs -WorkingDirectory $InstallDir
    $triggerLogon = New-ScheduledTaskTrigger -AtLogOn
    $triggerRepeat = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Minutes $effectiveMinutes)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName 'RigmeshAutoUpdate' -Action $action -Trigger @($triggerLogon, $triggerRepeat) -Settings $settings -Force | Out-Null
    Write-Host "Registered per-user scheduled task 'RigmeshAutoUpdate' (logon + every $effectiveMinutes minute(s))."
}

if (-not $DisableElevatedWorkerTask) {
    $workerLauncher = Join-Path $InstallDir 'scripts\launch-worker.vbs'
    if (Test-Path $workerLauncher) {
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $registerCmd = {
            param([string]$Launcher, [string]$WorkDir, [string]$User)
            $wAction = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument "`"$Launcher`" -NoAutoUpdate -SkipStartupUpdate -NoElevate" -WorkingDirectory $WorkDir
            $wTrigger = New-ScheduledTaskTrigger -AtLogOn -User $User
            $wPrincipal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Highest
            $wSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
            Register-ScheduledTask -TaskName 'RigmeshWorker' -Action $wAction -Trigger $wTrigger -Principal $wPrincipal -Settings $wSettings -Force | Out-Null
        }
        if ($isAdmin) {
            & $registerCmd $workerLauncher $InstallDir $env:USERNAME
            Write-Host "Registered elevated scheduled task 'RigmeshWorker' (AtLogOn, RunLevel=Highest, hidden background)."
        } elseif (-not $NoElevate) {
            try {
                Write-Host 'Requesting Administrator approval via UAC to register elevated background RigmeshWorker task...'
                $tmpReg = Join-Path $env:TEMP ('rigmesh-reg-worker-' + [guid]::NewGuid().ToString('N') + '.ps1')
                $safeLauncher = $workerLauncher.Replace("'", "''")
                $safeDir = $InstallDir.Replace("'", "''")
                $safeUser = $env:USERNAME.Replace("'", "''")
                @"
`$ErrorActionPreference = 'Stop'
`$wAction = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument '"$safeLauncher" -NoAutoUpdate -SkipStartupUpdate -NoElevate' -WorkingDirectory '$safeDir'
`$wTrigger = New-ScheduledTaskTrigger -AtLogOn -User '$safeUser'
`$wPrincipal = New-ScheduledTaskPrincipal -UserId '$safeUser' -LogonType Interactive -RunLevel Highest
`$wSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName 'RigmeshWorker' -Action `$wAction -Trigger `$wTrigger -Principal `$wPrincipal -Settings `$wSettings -Force | Out-Null
"@ | Set-Content -Path $tmpReg -Encoding UTF8
                try {
                    $elevProc = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $tmpReg) -Verb RunAs -PassThru -Wait
                    if ($elevProc.ExitCode -eq 0) {
                        Write-Host "Registered elevated scheduled task 'RigmeshWorker' (AtLogOn, RunLevel=Highest, hidden background)."
                    } else {
                        Write-Host "Warning: elevated RigmeshWorker task registration exited with code $($elevProc.ExitCode)."
                    }
                } finally {
                    Remove-Item -Force -ErrorAction SilentlyContinue $tmpReg
                }
            } catch {
                Write-Host "Warning: UAC elevation cancelled or unavailable; RigmeshWorker elevated task not registered ($($_.Exception.Message))."
            }
        } else {
            Write-Host 'Skipped elevated RigmeshWorker task registration (-NoElevate specified).'
        }
    }
}

if ($VerifyCapabilities -or $installedFfmpeg) {
    if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $PhpDir.TrimEnd('\') })) {
        $env:Path = "$PhpDir;$env:Path"
    }
    Write-Host 'Probing and verifying host encoders...'
    Invoke-Checked $phpExe @((Join-Path $InstallDir 'bin\rigmesh'), 'capabilities', '--verify-encoders') | Out-Host
}

if (-not $NoShortcuts) {
    $vbsPath = Join-Path $InstallDir 'scripts\launch-desktop.vbs'
    $iconPath = Join-Path $InstallDir 'assets\rigmesh.ico'
    if (Test-Path $vbsPath) {
        try {
            $wsh = New-Object -ComObject WScript.Shell
            foreach ($dir in @(
                [Environment]::GetFolderPath('Desktop'),
                [Environment]::GetFolderPath('Programs')
            )) {
                if (-not $dir -or -not (Test-Path $dir)) { continue }
                $lnkPath = Join-Path $dir 'Rigmesh.lnk'
                $sc = $wsh.CreateShortcut($lnkPath)
                $sc.TargetPath = 'wscript.exe'
                $sc.Arguments = "`"$vbsPath`""
                $sc.WorkingDirectory = $InstallDir
                $sc.Description = 'Rigmesh Desktop Control Center'
                if (Test-Path $iconPath) {
                    $sc.IconLocation = "$iconPath,0"
                }
                $sc.Save()
                Write-Host "Created shortcut: $lnkPath"
            }
        } catch {
            Write-Host "Warning: could not create Rigmesh shortcuts ($($_.Exception.Message))."
        }
    }
}

Write-Host 'Rigmesh Windows setup complete.'
