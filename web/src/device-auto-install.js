// The floating device window opens when Android dynamic verification starts.
// It must not auto-install the uploaded package while a scan or dynamic
// verification already owns the device: the second install races the runner's
// own install and can restart the emulator mid-probe.
export function shouldAutoInstallReviewDevice({
  ready = false,
  inUse = false,
  externalDevice = false,
  scanRunning = false,
  dynamicRunning = false,
} = {}) {
  return Boolean(ready && !inUse && !externalDevice && !scanRunning && !dynamicRunning);
}
