$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "native.ps1")

# The full Compose stack includes the Android runner, which requires Docker to
# pass /dev/kvm into the container.
Invoke-NativeCommand -FilePath "docker" -ArgumentList @("image", "inspect", "busybox:1.36") *> $null
if ($LASTEXITCODE -ne 0) {
  Write-Host "Pulling busybox:1.36 for the KVM check..."
  Invoke-NativeCommand -FilePath "docker" -ArgumentList @("pull", "busybox:1.36") *> $null
  if ($LASTEXITCODE -ne 0) {
    throw "Could not pull busybox:1.36 for the KVM check. Verify Docker Desktop can reach a registry."
  }
}
Invoke-NativeCommand -FilePath "docker" -ArgumentList @("run", "--rm", "--device", "/dev/kvm", "busybox:1.36", "true") *> $null
if ($LASTEXITCODE -ne 0) {
  throw "KVM prerequisite not met. Docker cannot access /dev/kvm, so the Android runner cannot start. Use the Docker Desktop WSL2 backend with nested virtualization enabled, or set `$env:HELIOSCAN_SKIP_ANDROID = 1` to run the core source/web stack without Android."
}
