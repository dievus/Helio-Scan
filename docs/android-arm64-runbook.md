# Android ARM64-Only App Runbook (x86_64 emulator)

**Scope:** Running and dynamically scanning Android packages that ship **only `arm64-v8a`** native code on the HelioScan `android-runner` emulator stack.

**Applies to:** APK / XAPK / APKS uploads, Frida-based modules, `install-multiple` installs.
**Last validated:** 3 December 2026 on API 34 AOSP emulator.

---

## 0. Known-good baseline

| Item | Working value |
|---|---|
| Emulator | **API 34 AOSP** (`helio-scan-android-<id> … API 34 · AOSP emulator`) |
| Package format | `.apks` (flat zip of splits) or `.xapk`; **never** a container renamed `.apk` |
| Manifest | original build (no patch). `extractNativeLibs="true"` only if the image rejects direct-from-APK ARM64 loads (observed on Android 15; not needed on API 34 AOSP) |
| Signing | all splits re-signed with the same certificate |
| Installer | installed with `adb -i com.android.vending` (recorded installer, not just a hook) |
| Frida scripts | current `bypass.js` + `pairipfix.js` with `HOOK_GET_INSTALL_SOURCE_INFO: false` |
| Runner image | rebuilt after latest `server.mjs` + `frida/` changes |

If a scan fails, compare against this baseline first.

---

## 1. Decision tree

```
Upload rejected / parse error?
  └─> §2  Package the app correctly

Installs, but crashes at startup or in ads?
  ├─ linker: "EM_AARCH64 (183) instead of EM_X86_64 (62)"?
  │    └─> §3  Extract native libs + re-sign
  ├─ ART GC crash with frida-agent frames (ReferenceMapVisitor)?
  │    └─> §4  Disable the getInstallSourceInfo hook
  ├─ artQuickGenericJniTrampoline in pcam.jar / app_pccache?
  │    └─> §5  Image translation incomplete — change target
  └─ "Failed to spawn / need Gadget / spawn timed out"?
       └─> §6  Restart frida-server

Platform reports "inconclusive" or "skipped"?
  └─> §7  Read the detector reason; it is usually correct
```

---

## 2. Package the app correctly

**Symptom**

```
INSTALL_PARSE_FAILED_UNEXPECTED_EXCEPTION:
Failed to parse /data/app/vmdl….tmp/base.apk: AndroidManifest.xml
```

**Cause:** the upload was treated as a single APK, but it is a container (XAPK/zip) or a renamed archive. The runner only takes the `install-multiple` path for `.xapk/.apks/.apkm/.zip`.

**Fix**

- Upload the `.xapk` as-is, **or** build an `.apks` from the signed splits:

  ```bash
  cd signed
  zip -0 ../<package>.apks *.apk        # flat, stored
  ```

  (or `python3 xapk_tool.py apks <work>`)

- Verify before upload:

  ```bash
  aapt2 dump badging <file>      # must print "package:"
  unzip -l <file>                # APKs at archive root, not nested
  ```

- A base split alone is not installable; include every required split.

---

## 3. Install succeeds, native code fails (`EM_AARCH64`)

**Before patching:** confirm the failure on the chosen image. On API 34 AOSP the
**original** ARM64 build loaded its libraries without any manifest change; the patch below
is only needed on images (Android 15 was one) that reject direct-from-APK ARM64 loads.

The runner now applies this automatically: when an ARM-only package is installed on an
x86 guest and its manifest has `extractNativeLibs=false`, it patches the compiled manifest,
re-signs the split set with a per-runner debug key, uninstalls the conflicting build, and
installs the patched set. Disable with `ANDROID_AUTO_EXTRACT_LIBS=0`. The manual path below
is still useful when you need to keep the original signature.

**Symptom**

```
linker: error: ".../split_config.arm64_v8a.apk!/lib/arm64-v8a/lib…so"
        is for EM_AARCH64 (183) instead of EM_X86_64 (62)
…
artQuickGenericJniTrampoline   SIGSEGV fault addr 0x0
```

**Cause:** `extractNativeLibs="false"` — ARM64 `.so` files are loaded directly from the APK zip, which bypasses the ARM translator.

**Fix: set `extractNativeLibs=true`, rebuild, re-sign, reinstall**

1. Decode the base APK:

   ```bash
   python3 xapk_tool.py decompile <app.xapk>
   # or: apktool d -f -o decoded <base.apk>
   ```

2. Edit `decoded/AndroidManifest.xml`:

   ```xml
   <application android:extractNativeLibs="true" … >
   ```

3. Rebuild and sign the whole split set with one key:

   ```bash
   python3 xapk_tool.py rebuild <work> --full-rebuild
   # writes <work>/signed/*.apk and <work>/<package>.apks
   ```

   `--full-rebuild` is required because the manifest changed (dex-only mode
   would keep the old manifest). Watch for resource-table regressions; if the
   app then crashes in `Resources`, see §5.

4. Install and verify:

   ```bash
   adb uninstall <package>
   adb install-multiple -r -t <base>.apk <config.*>.apk
   adb shell dumpsys package <package> | grep -E 'extractNativeLibs|primaryCpuAbi'
   # expect: extractNativeLibs=true, primaryCpuAbi=arm64-v8a
   adb shell "ls /data/app/*/<package>*/lib/arm64" | head
   # expect: extracted .so files
   ```

5. Confirm the libs are actually mapped at runtime:

   ```bash
   adb root
   P=$(adb shell pidof <package>)
   adb shell "cat /proc/$P/maps" | grep 'lib/arm64' | head
   ```

**Expected after fix:** most ARM64 libs load; the app reaches its UI.
**Still failing?** If a specific lib is still rejected (`libcrashlytics-trampoline.so` was on Android 15), or `pcam.jar` JNI crashes, the image's translation is incomplete → §5.

---

## 4. Frida-induced ART GC crash

**Symptom**

```
signal 11 (SIGSEGV) …
#00 art::ReferenceMapVisitor<…>::VisitFrame
#03 art::gc::collector::MarkCompact::ThreadFlipVisitor::Run
#05 artJniMethodEnd
#16 memfd:frida-agent-64.so
…
#15 JNI CallNonvirtualObjectMethod
#11 ApplicationPackageManager.getInstallSourceInfo
```

**Cause:** `pairipfix.js` hooked `ApplicationPackageManager.getInstallSourceInfo` and called the original through Frida. Ad SDKs call it constantly; at a JNI boundary a GC ran and stack-walking translated ARM64 frames crashed.

**Fix:** disable that hook — the getters already spoof the values.

```js
// pairipfix.js
var CONFIG = {
    …
    HOOK_GET_INSTALL_SOURCE_INFO: false,   // default
    …
};
```

Keep these hooks (constant-return, no original call):

- `ApplicationPackageManager.getInstallerPackageName`
- `InstallSourceInfo.getInstallingPackageName`
- `InstallSourceInfo.getInitiatingPackageName`
- `InstallSourceInfo.getOriginatingPackageName`
- `InstallSourceInfo.getPackageSource`

Only enable `HOOK_GET_INSTALL_SOURCE_INFO` if a target genuinely requires mutable `InstallSourceInfo` objects and the image is not translated.

---

## 5. Remaining native crash / resource crash → change target

**Symptom A — dynamic code loader**

```
#06 …/app_pccache/…/pcam.jar (offset 0x4000)
#00 artQuickGenericJniTrampoline
```

**Symptom B — extracted lib still rejected**

```
linker: error: "/data/app/.../lib/arm64/libcrashlytics-trampoline.so"
        is for EM_AARCH64 (183) instead of EM_X86_64 (62)
```

**Symptom C — resource table**

```
Resources$NotFoundException / crash during Activity.onCreate
```

**Causes**

- A/B: the x86_64 image's 64-bit ARM translation is partial. `abilist` and
  `ro.dalvik.vm.native.bridge` can look healthy while the linker still rejects
  ARM64 ELFs.
- C: `--full-rebuild` recompiled the resource table and lost fidelity.

**Fixes**

- **Primary:** scan on an **API 34 AOSP emulator** (validated) or a real ARM64
  device. Full ARM64 translation is the deciding factor.
- Cloud ARM (Genymotion SaaS, BrowserStack, AWS Device Farm, Corellium) for
  scale.
- For C: rebuild dex-only (`xapk_tool.py rebuild` without `--full-rebuild`), or
  patch only the binary manifest instead of recompiling resources.

---

## 5A. Pairip license gate — “Something went wrong”

**Symptom**

The app shows “Something went wrong — Check that Google Play is enabled …” and exits.
Logcat:

```
LicenseClient: Local install check failed due to wrong installer.
```

**Cause:** Pairip's local check reads the **installer recorded in the package**, not the
value returned by a hooked `getInstallerPackageName`. Installs that omit `adb -i` record
`installerPackageName=null`, so the runtime spoof never reaches the check. The presence of
`com.android.vending` on the image is not enough.

**Fix**

1. Install with the installer recorded:

   ```bash
   adb install-multiple -r -t -i com.android.vending <base>.apk <config.*>.apk
   adb shell dumpsys package <package> | grep -iE 'installer|packageSource'
   # expect: installerPackageName=com.android.vending
   ```

2. Load the license bypass in **every** process. Each dynamic module force-stops and
   spawns the app again; the chain must start with `pairipfix.js`:

   ```bash
   frida -U -f <package> -l /app/frida/pairipfix.js -l <module>.js -q -t 60
   ```

   The runner detects Pairip (`com/pairip/` in the dex) and prepends `pairipfix.js`
   automatically.

3. If the app reads `InstallSourceInfo` fields directly instead of the getters, set
   `HOOK_GET_INSTALL_SOURCE_INFO: true` in `pairipfix.js`. On translated images this hook
   can trigger the ART GC crash in §4 — prefer the `-i` install and the getter hooks.

4. If a previous failed check is cached, reset before retesting:

   ```bash
   adb shell pm clear <package>
   ```

---

## 5B. Sticky Frida sessions (default)

The runner no longer force-stops the app for every module. Behaviour:

- The **first** module spawns the app with its chain (`pairipfix.js` first when Pairip is
  detected) and records the PID.
- Later modules **attach** to that same running process (`frida -U -n <pkg>`); the launch,
  Pairip license, installer spoof and any other startup hooks are not undone.
- The app is restarted only when it is gone or the attach fails. Installation clears the
  cached PID.
- The hook chain still includes `pairipfix.js`, so a re-attach cannot reintroduce the
  license gate.

Disable and return to one-spawn-per-module:

```bash
ANDROID_FRIDA_STICKY=0
```

Tradeoff: module state now persists across modules. A module that leaves the app on a
different screen or in a modified state can influence later modules; the per-module spawn
existed to prevent that. Use the flag above when comparing results or debugging a module
in isolation.

Log line when a sticky attach cannot continue:

```
sticky frida attach failed; respawning <pkg> <module>
```

---

## 5C. Adaptive hook escalation (minimal instrumentation)

Not every app needs every bypass. The runner starts minimal and adds only what the
evidence requires:

- **Pairip** → `pairipfix.js` only when the uploaded dex contains `com/pairip/`.
- **Root/emulator/debugger/tamper/integrity** → `bypass.js` only when the suite's triage
  detects those checks; otherwise the bypass module is skipped.
- **Pinning** → the `ssl_pinning` module is added only when static pinning is detected.

If a module still fails, the runner reads the Frida output, the crash buffer, and the
app's PID-filtered logcat, then adds **only** the matching script and retries the module
once:

| Signal | Added script |
|---|---|
| `LicenseClient`, `LicenseCheckException`, `Local install check` | `pairipfix.js` |
| `SSLHandshakeException`, `CertPathValidator`, `Trust anchor`, `TrustManager`, `pinning` | `ssl-unpinning.js` + `native-ssl-unpinning.js` |
| root/emulator/debugger/tamper/integrity detection | `bypass.js` |

The app is restarted for the retry (sticky PID cleared), and the added scripts join the
startup set for all later modules, so the fix is not re-learned each time.

Log line:

```
adaptive hooks: <module> retrying with <script(s)>
```

Disable and keep only the static/triage selection:

```bash
ANDROID_FRIDA_ADAPTIVE=0
```

---

## 6. Frida server problems

**Symptoms**

```
Failed to spawn: need Gadget to attach on jailed Android … gadget-android-arm64.so
Failed to spawn: unexpectedly timed out while waiting for app to launch
frida-server SIGSEGV in gdbus / libsoup ("Transport endpoint is not connected")
```

**Causes**

- `adb root` / adbd restart kills the shell-started `frida-server`.
- The bundled server can crash on dropped sockets.

**Fix**

```bash
adb push /opt/frida-server-x86_64 /data/local/tmp/frida-server
adb shell chmod 755 /data/local/tmp/frida-server
adb shell "nohup /data/local/tmp/frida-server >/dev/null 2>&1 &"
adb shell pidof frida-server
frida-ps -U | head
```

Repeat between unstable runs. Do not treat a gadget error as an app finding.

---

## 7. Platform detectors (what the runner now does)

| Detector | Where | Behaviour |
|---|---|---|
| `emulatorCompatibility()` | before install | Rejects ARM-only builds when the guest has no matching ABI or no working ARM translator (props-based) |
| `probeArm64Execution()` / `finalizeInstall()` | after install | Launches once, watches the crash buffer; skips the dynamic phase on the ARM64-translation signature |
| `crashTextShowsArm64Translation()` in `runFridaModule()` | after each Frida module | Clears the crash buffer per spawn, detects `Guest architecture: 'arm64'` + `EM_AARCH64`/`artQuickGenericJniTrampoline`, sets `state.arm64TranslationBroken`, and returns that module and all later Frida modules as **skipped** |
| `SPOOF_INSTALLER` | all install paths | Adds `adb -i com.android.vending` so Pairip's local install check sees a Play Store installer |
| `packageUsesPairip()` | before Frida modules | Scans the uploaded dex for `com/pairip/`; prepends `pairipfix.js` first in every module chain when found |

Expected log lines:

```
abi preflight: <reason>
arm64 execution probe: launching <pkg> on x86_64,arm64-v8a
arm64 execution probe: <reason>
arm64 execution failure detected during frida module: <id>
```

A `skipped` result with one of these reasons is an **environment** result, not an app finding. Do not count it against the app.

---

## 8. Verification checklist

After any change to image, manifest, signing, or hooks:

- [ ] `aapt2 dump xmltree --file AndroidManifest.xml <base>.apk | grep extractNativeLibs`
- [ ] `apksigner verify --print-certs` shows one SHA-256 across all splits
- [ ] `dumpsys package` shows `extractNativeLibs=true`, `primaryCpuAbi=arm64-v8a`
- [ ] `dumpsys package` shows `installerPackageName=com.android.vending`
- [ ] `/data/app/*/<pkg>/lib/arm64/` is populated
- [ ] `/proc/<pid>/maps` contains `lib/arm64` mappings
- [ ] `logcat -b crash` is clean for 30 s after launch
- [ ] One Frida module completes without `ReferenceMapVisitor` or `artQuickGenericJniTrampoline`

---

## 9. Quick reference — `xapk_tool.py`

```bash
python3 xapk_tool.py decompile app.xapk            # extract + apktool decode
python3 xapk_tool.py decompile app.xapk --target all --jadx
python3 xapk_tool.py rebuild <work>                # dex-only + sign + .apks
python3 xapk_tool.py rebuild <work> --full-rebuild # manifest/res changes
python3 xapk_tool.py apks <work>                   # regenerate <package>.apks
python3 xapk_tool.py verify <work>                 # cert per split
python3 xapk_tool.py install <work> --uninstall
```

Work layout: `splits/`, `decompiled/<split>/`, `jadx/<split>/`, `rebuilt/`, `signed/`, `keys/`, `<package>.apks`.

---

## 10. Failure signature index

| Signature | Section |
|---|---|
| `INSTALL_PARSE_FAILED_UNEXPECTED_EXCEPTION … AndroidManifest.xml` | §2 |
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | uninstall first (new cert) |
| `INSTALL_FAILED_MISSING_SPLIT` | include all splits / upload `.apks` |
| `EM_AARCH64 … instead of EM_X86_64` | §3, then §5 |
| `artQuickGenericJniTrampoline` after `lib/arm64` extraction | §5 |
| `ReferenceMapVisitor` / `MarkCompact` + frida-agent | §4 |
| `SoLoaderDSONotFoundError: libreactnative.so` | §3/§5 |
| `Local install check failed due to wrong installer` | §5A |
| “Something went wrong — Check that Google Play is enabled” | §5A |
| `Failed to spawn` / `need Gadget` / `gdbus` SIGSEGV | §6 |
| `Resources$NotFoundException` after rebuild | §5 C |
