#!/usr/bin/env bash
set -euo pipefail

# The full Compose stack includes the Android runner, which requires Docker to
# pass /dev/kvm into the container. Fail before Compose with the actual reason
# instead of a mid-start device error.

if ! docker info >/dev/null 2>&1; then
  echo "Docker daemon is not reachable." >&2
  echo "Start Docker and try again." >&2
  exit 1
fi

if [ ! -e /dev/kvm ]; then
  echo "KVM prerequisite not met: /dev/kvm does not exist on this host." >&2
  echo "Set HELIOSCAN_SKIP_ANDROID=1 to start the core source/web stack without Android." >&2
  if grep -qi microsoft /proc/version 2>/dev/null; then
    echo "WSL2 detected. Enable nested virtualization, then restart WSL:" >&2
    echo "  Add to %UserProfile%\\.wslconfig:" >&2
    echo "    [wsl2]" >&2
    echo "    nestedVirtualization=true" >&2
    echo "  Run: wsl --shutdown" >&2
  else
    echo "Enable VT-x/AMD-V in the BIOS/hypervisor. If this is a VM, enable nested virtualization." >&2
  fi
  exit 1
fi

set +e
kvm_error="$(docker run --rm --device /dev/kvm busybox:1.36 true 2>&1)"
kvm_status=$?
set -e
if [ "$kvm_status" -eq 0 ]; then
  exit 0
fi

echo "KVM prerequisite not met: Docker cannot expose /dev/kvm to containers." >&2
echo "Docker error: ${kvm_error:-unknown error}" >&2
echo >&2
echo "Host:   $( . /etc/os-release 2>/dev/null && printf '%s %s' "${NAME:-Linux}" "${VERSION_ID:-}" || uname -s ) $(uname -r)" >&2
echo "Docker: $(docker info --format '{{.OperatingSystem}} | kernel {{.KernelVersion}} | server {{.ServerVersion}}' 2>/dev/null || echo unknown)" >&2
echo "Device: $(ls -l /dev/kvm 2>/dev/null || echo missing)" >&2
if docker info --format '{{json .SecurityOptions}}' 2>/dev/null | grep -qi rootless; then
  echo "Rootless Docker detected. Rootless mode cannot pass host devices such as /dev/kvm." >&2
fi
daemon_os="$(docker info --format '{{.OperatingSystem}}' 2>/dev/null || true)"
if printf '%s' "$daemon_os" | grep -qi 'docker desktop'; then
  echo >&2
  echo "Docker Desktop detected. Its LinuxKit VM does not expose /dev/kvm to containers," >&2
  echo "even when /dev/kvm exists on this host. Use native Docker Engine instead:" >&2
  echo "  sudo apt update" >&2
  echo "  sudo apt install -y docker.io" >&2
  echo "  sudo systemctl enable --now docker" >&2
  echo "  sudo usermod -aG docker \"$USER\"   # then log out/in, or use newgrp docker" >&2
  echo "  docker context use default" >&2
  echo "  docker run --rm --device /dev/kvm busybox:1.36 true" >&2
  echo "Then rerun ./start.sh. Do not use sudo for start.sh." >&2
elif grep -qi microsoft /proc/version 2>/dev/null; then
  echo >&2
  echo "WSL2 detected." >&2
  echo "1. Add nestedVirtualization=true under [wsl2] in %UserProfile%\\.wslconfig." >&2
  echo "2. Run 'wsl --shutdown', then restart Docker Desktop." >&2
  echo "3. If Docker Desktop still hides /dev/kvm, use Docker Engine installed directly inside WSL2." >&2
else
  echo >&2
  echo "Native Linux or VM detected." >&2
  echo "1. Verify kvm_intel or kvm_amd is loaded: lsmod | grep kvm" >&2
  echo "2. If this host is a VM, enable nested virtualization and expose the host CPU." >&2
  echo "3. Verify the daemon is local and not a remote/rootless Docker context." >&2
fi
echo >&2
echo "Raw check: docker run --rm --device /dev/kvm busybox:1.36 true" >&2
echo "Or set HELIOSCAN_SKIP_ANDROID=1 to run source/web reviews without the Android runner." >&2
exit 1
