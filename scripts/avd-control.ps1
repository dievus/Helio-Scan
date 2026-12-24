#Requires -Version 5.1
<#
.SYNOPSIS
  Start, stop, restart, list, create, and delete local Android AVDs without Android Studio.

.EXAMPLES
  powershell -ExecutionPolicy Bypass -File .\scripts\avd-control.ps1
  powershell -ExecutionPolicy Bypass -File .\scripts\avd-control.ps1 -Action list
  powershell -ExecutionPolicy Bypass -File .\scripts\avd-control.ps1 -Action status
  powershell -ExecutionPolicy Bypass -File .\scripts\avd-control.ps1 -Action start -Name Helio_API_34
  powershell -ExecutionPolicy Bypass -File .\scripts\avd-control.ps1 -Action restart -Name Helio_API_34 -ColdBoot
  powershell -ExecutionPolicy Bypass -File .\scripts\avd-control.ps1 -Action stop -Name Helio_API_34
  powershell -ExecutionPolicy Bypass -File .\scripts\avd-control.ps1 -Action create -Name Helio_API_34 -Api 34
#>
[CmdletBinding()]
param(
  [ValidateSet("menu", "list", "status", "info", "start", "stop", "restart", "root", "start-all", "stop-all", "create", "delete")]
  [string]$Action = "menu",
  [string]$Name,
  [int]$Api = 34,
  [string]$Image = "google_apis",
  [string]$Device = "pixel_6",
  [switch]$ColdBoot,
  [switch]$Root,
  [int]$BootTimeoutSeconds = 180
)

$ErrorActionPreference = "Stop"

function Find-AndroidSdk {
  $candidates = @(
    $env:ANDROID_HOME,
    $env:ANDROID_SDK_ROOT,
    (Join-Path $env:LOCALAPPDATA "Android\Sdk")
  ) | Where-Object { $_ -and (Test-Path (Join-Path $_ "emulator\emulator.exe")) }

  $sdk = $candidates | Select-Object -First 1
  if (-not $sdk) {
    throw "Android SDK not found. Set ANDROID_HOME or ANDROID_SDK_ROOT to the SDK folder."
  }
  return (Resolve-Path $sdk).Path
}

function Find-CmdlineTool([string]$FileName) {
  $root = Join-Path $script:Sdk "cmdline-tools"
  if (-not (Test-Path $root)) { return $null }
  return Get-ChildItem $root -Filter $FileName -Recurse -File -ErrorAction SilentlyContinue |
    Select-Object -First 1 -ExpandProperty FullName
}

$script:Sdk = Find-AndroidSdk
# Keep every child tool on the same SDK. A stale ANDROID_HOME otherwise makes
# sdkmanager install an image into one SDK while avdmanager looks in another.
$env:ANDROID_HOME = $script:Sdk
$env:ANDROID_SDK_ROOT = $script:Sdk
$script:Emulator = Join-Path $script:Sdk "emulator\emulator.exe"
$script:Adb = Join-Path $script:Sdk "platform-tools\adb.exe"
$script:AvdManager = Find-CmdlineTool "avdmanager.bat"
$script:SdkManager = Find-CmdlineTool "sdkmanager.bat"

if (-not (Test-Path $script:Adb)) {
  throw "adb.exe not found under $script:Sdk\platform-tools. Install platform-tools first."
}

function Get-Avds {
  & $script:Emulator -list-avds 2>$null |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -and $_ -notmatch "^(INFO|WARNING|ERROR)" }
}

function Get-EmulatorSerials {
  & $script:Adb devices 2>$null | ForEach-Object {
    if ($_ -match "^(emulator-\d+)\s+device") { $Matches[1] }
  }
}

function Get-AvdSerial([string]$AvdName) {
  foreach ($serial in Get-EmulatorSerials) {
    $reported = (& $script:Adb -s $serial emu avd name 2>$null | Select-Object -First 1)
    if ($null -eq $reported) { continue }
    if ($reported.Trim() -eq $AvdName) { return $serial }
  }
  return $null
}

function Get-AdbBindAddress {
  $listener = Get-NetTCPConnection -LocalPort 5037 -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $listener) { return $null }
  if ($listener.LocalAddress -in @("0.0.0.0", "::", "[::]")) { return "host.docker.internal:5037" }
  return "127.0.0.1:5037 (host-only)"
}

function Show-ConnectionInfo([string]$AvdName) {
  if (-not $AvdName) { return }
  $serial = Get-AvdSerial $AvdName
  if (-not $serial) {
    Write-Host "[$AvdName] is not running." -ForegroundColor Yellow
    return
  }
  $api = (& $script:Adb -s $serial shell getprop ro.build.version.sdk 2>$null | Out-String).Trim()
  $identity = (& $script:Adb -s $serial shell id 2>$null | Out-String).Trim()
  $rooted = $identity -match "uid=0"
  $rootLabel = if ($rooted) { "rooted" } else { "not rooted" }
  $bind = Get-AdbBindAddress

  Write-Host ""
  Write-Host "Connection information - $AvdName" -ForegroundColor Cyan
  Write-Host "  Serial       : $serial"
  Write-Host "  API / root   : $api / $rootLabel"
  Write-Host "  ADB shell    : adb -s $serial shell"
  Write-Host "  Install APK  : adb -s $serial install -r app.apk"
  if (Get-Command scrcpy -ErrorAction SilentlyContinue) {
    Write-Host "  Screen mirror: scrcpy -s $serial"
  }
  if ($bind -eq "host.docker.internal:5037") {
    Write-Host "  HelioScan    : External ADB host.docker.internal:5037 | serial $serial"
  } elseif ($bind) {
    Write-Host "  HelioScan    : $bind - run 'adb -a -P 5037 nodaemon server' to expose it to Docker"
  } else {
    Write-Host "  HelioScan    : start the host ADB server with 'adb -a -P 5037 nodaemon server'"
  }
  Write-Host ""
}

function Wait-ForBoot([string]$Serial, [int]$TimeoutSeconds = 180) {
  & $script:Adb -s $Serial wait-for-device | Out-Null
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  while ((Get-Date) -lt $deadline) {
    $boot = (& $script:Adb -s $Serial shell getprop sys.boot_completed 2>$null | Out-String).Trim()
    if ($boot -eq "1") { return $true }
    Start-Sleep -Seconds 2
  }
  return $false
}

function Ensure-AvdKeyboard([string]$AvdName) {
  $configPath = Join-Path $env:USERPROFILE ".android\avd\$AvdName.avd\config.ini"
  if (-not (Test-Path $configPath)) { return }
  $lines = @(Get-Content $configPath)
  $changed = $false
  for ($i = 0; $i -lt $lines.Count; $i++) {
    if ($lines[$i] -match "^hw\.keyboard\s*=") {
      if ($lines[$i] -ne "hw.keyboard=yes") {
        $lines[$i] = "hw.keyboard=yes"
        $changed = $true
      }
    }
  }
  if (-not ($lines | Where-Object { $_ -match "^hw\.keyboard\s*=" })) {
    $lines += "hw.keyboard=yes"
    $changed = $true
  }
  if ($changed) {
    Set-Content -Path $configPath -Value $lines -Encoding ASCII
    Write-Host "[$AvdName] enabled hardware keyboard for navigation buttons." -ForegroundColor DarkGray
  }
}

function Assert-AvdImage([string]$AvdName) {
  $configPath = Join-Path $env:USERPROFILE ".android\avd\$AvdName.avd\config.ini"
  if (-not (Test-Path $configPath)) { return }
  $line = Get-Content $configPath | Where-Object { $_ -match "^image\.sysdir\.1=" } | Select-Object -First 1
  if (-not $line) { return }
  $relative = ($line -split "=", 2)[1].Trim()
  $imagePath = Join-Path $script:Sdk $relative
  if (-not (Test-Path $imagePath)) {
    throw "AVD '$AvdName' points to a missing system image: $relative. Re-run -Action create -Name $AvdName -Api <level> or install the image with sdkmanager."
  }
}

function Enable-AvdRoot([string]$AvdName) {
  if (-not $AvdName) { throw "AVD name is required." }
  $serial = Get-AvdSerial $AvdName
  if (-not $serial) {
    throw "[$AvdName] is not running. Start it first."
  }
  Write-Host "[$AvdName] requesting root on $serial..." -ForegroundColor Cyan
  $output = (& $script:Adb -s $serial root 2>&1 | Out-String)
  if ($output -match "cannot run as root|production builds|not allowed") {
    Write-Warning "[$AvdName] does not allow adb root. Use a google_apis/userdebug image, not a Play Store image."
    return $false
  }
  & $script:Adb -s $serial wait-for-device | Out-Null
  $deadline = (Get-Date).AddSeconds(30)
  while ((Get-Date) -lt $deadline) {
    $identity = (& $script:Adb -s $serial shell id 2>$null | Out-String).Trim()
    if ($identity -match "uid=0") {
      Write-Host "[$AvdName] rooted: $identity" -ForegroundColor Green
      return $true
    }
    Start-Sleep -Seconds 1
  }
  Write-Warning "[$AvdName] did not report uid=0 after adb root."
  return $false
}

function Start-Avd([string]$AvdName, [switch]$Cold, [switch]$Root) {
  if (-not $AvdName) { throw "AVD name is required." }
  if ((Get-Avds) -notcontains $AvdName) {
    throw "AVD '$AvdName' does not exist. Use -Action create or the menu."
  }
  Assert-AvdImage $AvdName
  Ensure-AvdKeyboard $AvdName

  $existing = Get-AvdSerial $AvdName
  if ($existing) {
    Write-Host "[$AvdName] already running at $existing" -ForegroundColor Yellow
    return $existing
  }

  $emulatorArgs = @(
    "-avd", $AvdName,
    "-gpu", "auto",
    "-netdelay", "none",
    "-netspeed", "full",
    "-no-metrics"
  )
  if ($Cold) { $emulatorArgs += "-no-snapshot-load" }

  # Keep the emulator's console spam out of this control terminal. The GUI
  # window still opens; only the log file gets the INFO/WARNING stream.
  $logDir = Join-Path $env:TEMP "helio-avd"
  New-Item -ItemType Directory -Force -Path $logDir | Out-Null
  $stdoutLog = Join-Path $logDir "$AvdName.out.log"
  $stderrLog = Join-Path $logDir "$AvdName.err.log"

  Write-Host "[$AvdName] starting emulator..." -ForegroundColor Cyan
  $process = Start-Process -FilePath $script:Emulator -ArgumentList $emulatorArgs `
    -RedirectStandardOutput $stdoutLog `
    -RedirectStandardError $stderrLog `
    -PassThru
  Write-Host "[$AvdName] log: $stdoutLog" -ForegroundColor DarkGray

  $deadline = (Get-Date).AddSeconds($BootTimeoutSeconds)
  $serial = $null
  while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    $serial = Get-AvdSerial $AvdName
    if ($serial) { break }
    if ($process.HasExited) {
      throw "Emulator for '$AvdName' exited with code $($process.ExitCode). Run it directly to see the error."
    }
  }

  if (-not $serial) {
    throw "Emulator for '$AvdName' did not appear in adb within $BootTimeoutSeconds seconds."
  }

  Write-Host "[$AvdName] adb is up at $serial; waiting for Android boot..." -ForegroundColor Cyan
  if (-not (Wait-ForBoot $serial $BootTimeoutSeconds)) {
    throw "Android did not finish booting within $BootTimeoutSeconds seconds."
  }

  $api = (& $script:Adb -s $serial shell getprop ro.build.version.sdk 2>$null | Out-String).Trim()
  Write-Host "[$AvdName] ready at $serial (API $api)" -ForegroundColor Green
  if ($Root) { [void](Enable-AvdRoot $AvdName) }
  Show-ConnectionInfo $AvdName
  return $serial
}

function Stop-Avd([string]$AvdName) {
  if (-not $AvdName) { throw "AVD name is required." }
  $serial = Get-AvdSerial $AvdName
  if (-not $serial) {
    Write-Host "[$AvdName] is not running." -ForegroundColor Yellow
    return
  }

  Write-Host "[$AvdName] stopping $serial..." -ForegroundColor Cyan
  & $script:Adb -s $serial emu kill | Out-Null
  $deadline = (Get-Date).AddSeconds(30)
  while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 1
    if (-not (Get-AvdSerial $AvdName)) {
      Write-Host "[$AvdName] stopped." -ForegroundColor Green
      return
    }
  }
  Write-Warning "[$AvdName] still appears in adb. It may still be shutting down."
}

function Restart-Avd([string]$AvdName, [switch]$Cold, [switch]$Root) {
  Stop-Avd $AvdName
  Start-Sleep -Seconds 2
  return Start-Avd $AvdName -Cold:$Cold -Root:$Root
}

function Show-Status {
  $avds = @(Get-Avds)
  if (-not $avds.Count) {
    Write-Host "No AVDs found. Create one with -Action create -Name <name> -Api 34." -ForegroundColor Yellow
    return
  }

  Write-Host ("{0,-28} {1,-16} {2}" -f "AVD", "SERIAL", "STATE")
  Write-Host ("{0,-28} {1,-16} {2}" -f "---", "------", "-----")
  foreach ($avd in $avds) {
    $serial = Get-AvdSerial $avd
    if ($serial) {
      $boot = (& $script:Adb -s $serial shell getprop sys.boot_completed 2>$null | Out-String).Trim()
      $api = (& $script:Adb -s $serial shell getprop ro.build.version.sdk 2>$null | Out-String).Trim()
      $state = if ($boot -eq "1") { "running, booted, API $api" } else { "running, booting" }
    } else {
      $state = "stopped"
    }
    $serialText = if ($serial) { $serial } else { "-" }
    Write-Host ("{0,-28} {1,-16} {2}" -f $avd, $serialText, $state)
  }
  foreach ($avd in $avds) {
    if (Get-AvdSerial $avd) { Show-ConnectionInfo $avd }
  }
}

function New-Avd {
  param(
    [Parameter(Mandatory = $true)][string]$AvdName,
    [int]$ApiLevel = 34,
    [string]$ImageType = "google_apis",
    [string]$DeviceProfile = "pixel_6"
  )

  if (-not $script:SdkManager -or -not $script:AvdManager) {
    throw "sdkmanager.bat or avdmanager.bat was not found under the SDK cmdline-tools folder."
  }
  if ((Get-Avds) -contains $AvdName) {
    throw "AVD '$AvdName' already exists."
  }

  $package = "system-images;android-$ApiLevel;$ImageType;x86_64"
  $imagePath = Join-Path $script:Sdk "system-images\android-$ApiLevel\$ImageType\x86_64"
  if (-not (Test-Path $imagePath)) {
    Write-Host "Installing $package..." -ForegroundColor Cyan
    & $script:SdkManager $package
    if ($LASTEXITCODE -ne 0) { throw "sdkmanager failed for $package." }
  }

  Write-Host "Creating AVD '$AvdName'..." -ForegroundColor Cyan
  "no" | & $script:AvdManager create avd -n $AvdName -k $package -d $DeviceProfile --force
  if ($LASTEXITCODE -ne 0) { throw "avdmanager failed to create '$AvdName'." }
  Write-Host "[$AvdName] created." -ForegroundColor Green
}

function Remove-Avd([string]$AvdName) {
  if (-not $AvdName) { throw "AVD name is required." }
  if (-not $script:AvdManager) { throw "avdmanager.bat was not found under the SDK cmdline-tools folder." }
  $serial = Get-AvdSerial $AvdName
  if ($serial) { Stop-Avd $AvdName }
  Write-Host "Deleting AVD '$AvdName'..." -ForegroundColor Cyan
  "yes" | & $script:AvdManager delete avd -n $AvdName
  if ($LASTEXITCODE -ne 0) { throw "avdmanager failed to delete '$AvdName'." }
  Write-Host "[$AvdName] deleted." -ForegroundColor Green
}

function Read-AvdName([string]$Prompt = "AVD name") {
  $avds = @(Get-Avds)
  if (-not $avds.Count) {
    Write-Host "No AVDs available. Create one first." -ForegroundColor Yellow
    return $null
  }
  Write-Host "Available AVDs:" -ForegroundColor Cyan
  for ($i = 0; $i -lt $avds.Count; $i++) {
    Write-Host ("  {0}) {1}" -f ($i + 1), $avds[$i])
  }
  $answer = Read-Host $Prompt
  if ($answer -match "^\d+$") {
    $index = [int]$answer - 1
    if ($index -ge 0 -and $index -lt $avds.Count) { return $avds[$index] }
  }
  if ($avds -contains $answer) { return $answer }
  Write-Warning "Unknown AVD '$answer'."
  return $null
}

function Pause-Menu {
  [void](Read-Host "Press Enter to continue")
}

function Show-Menu {
  while ($true) {
    Clear-Host
    Write-Host "Android AVD Control" -ForegroundColor Cyan
    Write-Host "SDK: $script:Sdk"
    Write-Host ""
    Write-Host "  1) List AVDs"
    Write-Host "  2) Status"
    Write-Host "  3) Start AVD"
    Write-Host "  4) Stop AVD"
    Write-Host "  5) Restart AVD"
    Write-Host "  6) Start all AVDs"
    Write-Host "  7) Stop all AVDs"
    Write-Host "  8) Create API 34 AVD"
    Write-Host "  9) Delete AVD"
    Write-Host " 10) Root a running AVD"
    Write-Host " 11) Connection information"
    Write-Host "  0) Quit"
    Write-Host ""

    $choice = Read-Host "Select an option"
    try {
      switch ($choice) {
        "1" {
          $avds = @(Get-Avds)
          if ($avds.Count) { $avds | ForEach-Object { Write-Host "  $_" } } else { Write-Host "No AVDs found." }
        }
        "2" { Show-Status }
        "3" {
          $avd = Read-AvdName
          if ($avd) {
            $cold = (Read-Host "Cold boot? [y/N]") -match "^[Yy]"
            $rootAfter = (Read-Host "Root after boot? [y/N]") -match "^[Yy]"
            [void](Start-Avd $avd -Cold:$cold -Root:$rootAfter)
          }
        }
        "4" {
          $avd = Read-AvdName
          if ($avd) { Stop-Avd $avd }
        }
        "5" {
          $avd = Read-AvdName
          if ($avd) {
            $cold = (Read-Host "Cold boot? [y/N]") -match "^[Yy]"
            $rootAfter = (Read-Host "Root after boot? [y/N]") -match "^[Yy]"
            [void](Restart-Avd $avd -Cold:$cold -Root:$rootAfter)
          }
        }
        "6" {
          foreach ($avd in @(Get-Avds)) {
            try { [void](Start-Avd $avd -Root:$Root) } catch { Write-Warning "${avd}: $($_.Exception.Message)" }
          }
        }
        "7" {
          foreach ($avd in @(Get-Avds)) {
            try { Stop-Avd $avd } catch { Write-Warning "${avd}: $($_.Exception.Message)" }
          }
        }
        "8" {
          $newName = Read-Host "New AVD name [Helio_API_34]"
          if (-not $newName) { $newName = "Helio_API_34" }
          $newApi = Read-Host "API level [34]"
          if (-not $newApi) { $newApi = "34" }
          $newImage = Read-Host "Image type [google_apis] (google_apis or google_apis_playstore)"
          if (-not $newImage) { $newImage = "google_apis" }
          New-Avd -AvdName $newName -ApiLevel ([int]$newApi) -ImageType $newImage
        }
        "9" {
          $avd = Read-AvdName
          if ($avd) {
            $confirm = Read-Host "Delete '$avd' permanently? [y/N]"
            if ($confirm -match "^[Yy]") { Remove-Avd $avd }
          }
        }
        "10" {
          $avd = Read-AvdName
          if ($avd) { [void](Enable-AvdRoot $avd) }
        }
        "11" {
          $avd = Read-AvdName
          if ($avd) { Show-ConnectionInfo $avd }
        }
        "0" { return }
        default { Write-Warning "Unknown option." }
      }
    } catch {
      Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    }
    Pause-Menu
  }
}

switch ($Action) {
  "list" {
    @(Get-Avds) | ForEach-Object { Write-Output $_ }
  }
  "status" { Show-Status }
  "info" {
    if (-not $Name) { throw "-Name is required for -Action info." }
    Show-ConnectionInfo $Name
  }
  "start" {
    if (-not $Name) { throw "-Name is required for -Action start." }
    [void](Start-Avd $Name -Cold:$ColdBoot -Root:$Root)
  }
  "stop" {
    if (-not $Name) { throw "-Name is required for -Action stop." }
    Stop-Avd $Name
  }
  "restart" {
    if (-not $Name) { throw "-Name is required for -Action restart." }
    [void](Restart-Avd $Name -Cold:$ColdBoot -Root:$Root)
  }
  "root" {
    if (-not $Name) { throw "-Name is required for -Action root." }
    [void](Enable-AvdRoot $Name)
  }
  "start-all" {
    foreach ($avd in @(Get-Avds)) {
      try { [void](Start-Avd $avd) } catch { Write-Warning "${avd}: $($_.Exception.Message)" }
    }
  }
  "stop-all" {
    foreach ($avd in @(Get-Avds)) {
      try { Stop-Avd $avd } catch { Write-Warning "${avd}: $($_.Exception.Message)" }
    }
  }
  "create" {
    if (-not $Name) { throw "-Name is required for -Action create." }
    New-Avd -AvdName $Name -ApiLevel $Api -ImageType $Image -DeviceProfile $Device
  }
  "delete" {
    if (-not $Name) { throw "-Name is required for -Action delete." }
    Remove-Avd $Name
  }
  default { Show-Menu }
}
