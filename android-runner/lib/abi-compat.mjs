// Native ABI compatibility helpers shared by the runner's package preflight
// paths. The API 30 x86 emulator image includes 32-bit ARM translation, so
// armeabi-v7a packages with minSdk <= 30 must switch to that AVD before the
// compatibility check instead of being rejected against the API 34 x86_64 AVD.
// Packages that ship 32-bit x86 libs plus arm64 (but no x86_64) also belong on
// that image when minSdk allows it: the API 34 x86_64 image has no 32-bit x86
// support, so it installs such an APK as translated ARM64 and packers that
// select a native payload from Build.CPU_ABI (for example 360 Jiagu) load an
// x86_64 helper into an AArch64 process and crash at startup.

export const ARM32_FALLBACK_API_LEVEL = 30;

export function nativeAbiProfile(nativeAbis = []) {
  const abis = [...new Set((Array.isArray(nativeAbis) ? nativeAbis : [])
    .map((abi) => String(abi || "").trim())
    .filter(Boolean))];
  const arm32 = abis.some((abi) => abi === "armeabi-v7a" || abi === "armeabi");
  const arm64 = abis.includes("arm64-v8a");
  const x86_32 = abis.includes("x86");
  const x86_64 = abis.includes("x86_64");
  const x86 = abis.some((abi) => abi.startsWith("x86"));
  // x86 32-bit payloads are only selectable on the API 30 x86 image when the
  // APK has no x86_64 slice of its own.
  const mixed_x86_arm64 = x86_32 && !x86_64 && arm64;
  const prefer32 = abis.length > 0
    && !x86_64
    && (
      (!arm64 && (x86_32 || arm32))
      || mixed_x86_arm64
    );
  return {
    abis,
    arm32,
    arm64,
    x86,
    x86_32,
    x86_64,
    mixed_x86_arm64,
    arm32_only: arm32 && !arm64 && !x86,
    prefer32,
  };
}

export function prefers32BitEmulator(nativeAbis = []) {
  return nativeAbiProfile(nativeAbis).prefer32;
}

export function arm32FallbackBlockReason(nativeAbis = [], minSdk = 0) {
  const profile = nativeAbiProfile(nativeAbis);
  const api = Number(minSdk) || 0;
  if (!profile.arm32_only || api <= ARM32_FALLBACK_API_LEVEL) return null;
  return `Package only contains 32-bit ARM native libraries (${profile.abis.join(", ")}) and requires Android API ${api}. The x86_64 emulator cannot load 32-bit ARM, the 32-bit x86 fallback is API ${ARM32_FALLBACK_API_LEVEL}, and Google does not publish 32-bit x86 system images above API ${ARM32_FALLBACK_API_LEVEL}, so there is no emulator image to install. Use an external ARM64 device that supports 32-bit apps, or upload a build with x86_64 libraries.`;
}
