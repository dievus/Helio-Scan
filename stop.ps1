$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
. (Join-Path $PSScriptRoot "scripts\native.ps1")
Invoke-NativeCommand -FilePath "docker" -ArgumentList @("compose", "--profile", "android", "down")
if ($LASTEXITCODE -ne 0) {
  throw "Docker Compose failed to stop the stack."
}
Write-Host "HelioScan stopped."
