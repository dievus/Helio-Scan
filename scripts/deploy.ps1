$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
. (Join-Path $PSScriptRoot "native.ps1")

& (Join-Path $PSScriptRoot "check-kvm.ps1")

Write-Host "Updating HelioScan..."
$composeArguments = @("compose", "up", "-d", "--build") + $args
Invoke-NativeCommand -FilePath "docker" -ArgumentList $composeArguments
if ($LASTEXITCODE -ne 0) {
  throw "Docker Compose failed to update the stack."
}

& (Join-Path $PSScriptRoot "wait-for-web.ps1")
if ($LASTEXITCODE -ne 0) {
  throw "The stack did not become healthy. Run 'docker compose logs api web' for details."
}

function Get-DotEnvValue([string]$key, [string]$default) {
  if (-not (Test-Path ".env")) { return $default }
  $line = Get-Content ".env" | Where-Object { $_ -match ("^" + [regex]::Escape($key) + "=") } | Select-Object -Last 1
  if (-not $line) { return $default }
  return ($line.Substring($key.Length + 1)).Trim()
}

$webPort = Get-DotEnvValue "WEB_HTTPS_PORT" "18444"
Write-Host "HelioScan is ready at https://127.0.0.1:$webPort"
