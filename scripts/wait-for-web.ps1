$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
. (Join-Path $PSScriptRoot "native.ps1")

function Get-DotEnvValue([string]$key, [string]$default) {
  if (-not (Test-Path ".env")) { return $default }
  $line = Get-Content ".env" | Where-Object { $_ -match ("^" + [regex]::Escape($key) + "=") } | Select-Object -Last 1
  if (-not $line) { return $default }
  return ($line.Substring($key.Length + 1)).Trim()
}

$webPort = Get-DotEnvValue "WEB_HTTPS_PORT" "18444"
$healthUrl = "https://127.0.0.1:$webPort/api/health"

# Docker Desktop occasionally leaves the published web port without a working
# proxy after a container is recreated: TCP connects, then the TLS handshake is
# reset. Restarting the web container reattaches the proxy. Verify the public
# endpoint and repair it automatically instead of leaving the site dark.
function Wait-HelioScanWeb([int]$attempts) {
  for ($attempt = 0; $attempt -lt $attempts; $attempt += 1) {
    Invoke-NativeCommand -FilePath "curl.exe" -ArgumentList @("-kfsS", "--max-time", "2", $healthUrl) *> $null
    if ($LASTEXITCODE -eq 0) { return $true }
    Start-Sleep -Seconds 2
  }
  return $false
}

if (Wait-HelioScanWeb 90) { exit 0 }

Write-Host "The web endpoint is not reachable after startup. Restarting the web container to refresh the Docker port proxy..."
Invoke-NativeCommand -FilePath "docker" -ArgumentList @("compose", "restart", "web") | Out-Host

if (Wait-HelioScanWeb 60) { exit 0 }

Write-Error "The stack did not become healthy. Run 'docker compose logs api web' for details."
exit 1
