$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "native.ps1")
$root = Split-Path -Parent $PSScriptRoot
$dir = Join-Path $root "certs"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$crt = Join-Path $dir "server.crt"
$key = Join-Path $dir "server.key"
if ($env:REGENERATE_CERTS -ne "1" -and (Test-Path $crt) -and (Test-Path $key) -and ((Get-Item $crt).Length -gt 0)) { exit 0 }
if (-not $env:PUBLIC_HOST) {
  $envFile = Join-Path $root ".env"
  if (Test-Path $envFile) {
    $line = Get-Content $envFile | Where-Object { $_ -match '^PUBLIC_HOST=' } | Select-Object -Last 1
    if ($line) { $env:PUBLIC_HOST = $line.Substring('PUBLIC_HOST='.Length) }
  }
}
$san = "DNS:localhost,IP:127.0.0.1,IP:::1"
if ($env:PUBLIC_HOST) {
  if ($env:PUBLIC_HOST -match '^[0-9.]+$') { $san += ",IP:$($env:PUBLIC_HOST)" } else { $san += ",DNS:$($env:PUBLIC_HOST)" }
}
$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl) {
  $candidate = Join-Path $env:ProgramFiles "Git\usr\bin\openssl.exe"
  if (Test-Path $candidate) { $openssl = $candidate } else { throw "openssl is required to generate the self-signed certificate." }
} else {
  $openssl = $openssl.Source
}
Invoke-NativeCommand -FilePath $openssl -ArgumentList @("req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "825", "-keyout", $key, "-out", $crt, "-subj", "/CN=localhost", "-addext", "subjectAltName=$san", "-addext", "keyUsage=digitalSignature,keyEncipherment", "-addext", "extendedKeyUsage=serverAuth") | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "Failed to generate the self-signed TLS certificate."
}
Write-Host "Generated self-signed TLS certificate in certs/."
