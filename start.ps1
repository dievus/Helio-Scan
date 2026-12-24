$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
. (Join-Path $PSScriptRoot "scripts\native.ps1")

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
  throw "Docker is required. Install Docker Desktop and try again."
}

Invoke-NativeCommand -FilePath "docker" -ArgumentList @("info") *> $null
if ($LASTEXITCODE -ne 0) {
  throw "Docker is not running. Start Docker Desktop and try again."
}

function New-Secret([int]$bytes = 32) {
  $buffer = New-Object byte[] $bytes
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buffer)
  return [Convert]::ToBase64String($buffer)
}

function Get-DotEnvValue([string]$key, [string]$default) {
  if (-not (Test-Path ".env")) { return $default }
  $line = Get-Content ".env" | Where-Object { $_ -match ("^" + [regex]::Escape($key) + "=") } | Select-Object -Last 1
  if (-not $line) { return $default }
  return ($line.Substring($key.Length + 1)).Trim()
}

if (-not (Test-Path ".env")) {
  Copy-Item ".env.example" ".env"
  $content = Get-Content ".env" -Raw
  $content = $content.Replace("POSTGRES_PASSWORD=", "POSTGRES_PASSWORD=$(New-Secret 24)")
  $content = $content.Replace("ANDROID_RUNNER_TOKEN=", "ANDROID_RUNNER_TOKEN=$(New-Secret 24)")
  $content = $content.Replace("BROWSER_RUNNER_TOKEN=", "BROWSER_RUNNER_TOKEN=$(New-Secret 24)")
  $content = $content.Replace("WEB_RUNNER_TOKEN=", "WEB_RUNNER_TOKEN=$(New-Secret 24)")
  $content = $content.Replace("VAULT_MASTER_KEY=", "VAULT_MASTER_KEY=$(New-Secret 32)")
  [System.IO.File]::WriteAllText((Join-Path $PSScriptRoot ".env"), $content, (New-Object System.Text.UTF8Encoding($false)))
  Write-Host "Created .env with generated secrets."
}

if (-not (Test-Path "opencode-auth.json")) {
  [System.IO.File]::WriteAllText((Join-Path $PSScriptRoot "opencode-auth.json"), "{}", (New-Object System.Text.UTF8Encoding($false)))
  Write-Host "Created a placeholder opencode-auth.json. Deterministic reviews work now; add OpenCode credentials in Settings for AI review."
}

& (Join-Path $PSScriptRoot "scripts\generate-certs.ps1")

$skipAndroidValue = if ($env:HELIOSCAN_SKIP_ANDROID) { $env:HELIOSCAN_SKIP_ANDROID } else { Get-DotEnvValue "HELIOSCAN_SKIP_ANDROID" "0" }
$env:HELIOSCAN_SKIP_ANDROID = $skipAndroidValue
$skipAndroid = $skipAndroidValue -match '^(1|true|yes)$'
$composeArgs = @("compose")
if ($skipAndroid) {
  Write-Warning "HELIOSCAN_SKIP_ANDROID is set: starting the core stack without the Android runner."
} else {
  & (Join-Path $PSScriptRoot "scripts\check-kvm.ps1")
  $composeArgs += @("--profile", "android")
}

$webPort = Get-DotEnvValue "WEB_HTTPS_PORT" "8443"
$webUrl = "https://127.0.0.1:$webPort"

Write-Host "Starting HelioScan (project helio-scan). The first build can take a while..."
Invoke-NativeCommand -FilePath "docker" -ArgumentList ($composeArgs + @("up", "-d", "--build"))
if ($LASTEXITCODE -ne 0) {
  throw "Docker Compose failed to start the stack."
}

$ready = $false
for ($attempt = 0; $attempt -lt 180; $attempt += 1) {
  Invoke-NativeCommand -FilePath "curl.exe" -ArgumentList @("-kfsS", "--max-time", "2", "$webUrl/api/health") *> $null
  if ($LASTEXITCODE -eq 0) { $ready = $true; break }
  Start-Sleep -Seconds 2
}

if (-not $ready) {
  throw "The stack did not become healthy. Run 'docker compose logs api web' for details."
}

Write-Host "HelioScan is ready at $webUrl"
Write-Host "The certificate is self-signed. Accept the browser warning once for $webPort."
Start-Process $webUrl
