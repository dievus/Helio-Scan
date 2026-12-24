$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

$Docker = if ($env:DOCKER) { $env:DOCKER } else { "docker" }
$Project = if ($env:COMPOSE_PROJECT_NAME) { $env:COMPOSE_PROJECT_NAME } else { "helio-scan" }

if (-not (Get-Command $Docker -ErrorAction SilentlyContinue)) {
  throw "Docker CLI not found: $Docker"
}

New-Item -ItemType Directory -Force -Path "backups" | Out-Null
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$outDir = "backups\volumes-$stamp"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$volumes = @(
  "${Project}_postgres_data",
  "${Project}_review_data",
  "${Project}_review_workspaces",
  "${Project}_android_avd"
)

$pwdPath = (Get-Location).Path
foreach ($volume in $volumes) {
  & $Docker volume inspect $volume 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Write-Host "Skipping missing volume: $volume"
    continue
  }
  $archiveName = "$volume.tar.gz"
  $hostArchiveDir = Join-Path $pwdPath $outDir
  Write-Host "Backing up $volume -> $(Join-Path $outDir $archiveName)"
  & $Docker run --rm `
    -v "${volume}:/volume:ro" `
    -v "${hostArchiveDir}:/backup" `
    alpine:3.20 `
    tar -czf "/backup/$archiveName" -C /volume .
  if ($LASTEXITCODE -ne 0) { throw "Failed to back up $volume" }
}

Write-Host "Volume backups written under $outDir"
Write-Host "Also run scripts/backup-postgres.sh for a logical SQL dump."
