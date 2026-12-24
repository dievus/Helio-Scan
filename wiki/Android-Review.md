# Android Review

HelioScan statically assesses APK, AAB, APKS, and XAPK packages. Packages are never installed or executed during static assessment.

## Supported formats

- `.apk`
- `.aab`
- `.apks`
- `.xapk`
- `.apkm`

## Dual upload (APK + source + mapping)

On create, when the primary upload is an Android package you can optionally attach:

| Input | Purpose |
|---|---|
| **Companion source** | Project ZIP or folder for readable static/AI analysis |
| **Mapping file** | ProGuard/R8 `mapping.txt`, Tiny, or Enigma map to restore original names in decompiled Java. Recommended for obfuscated release APKs. |

Rules:

- The APK remains authoritative for shipping posture, explorer, and dynamic install.
- Companion source is extracted into the review workspace `repo` and kept under `_companion-source/`.
- Source and APK AI lanes both run when companion source is present.
- An uploaded mapping forces a fresh jadx decode with `--deobf`. Tiny/Enigma maps are passed via `--mappings-path`; ProGuard/R8 maps are applied to `_decompiled/sources` after decode.
- Decode cache is invalidated when a mapping is attached so obfuscated trees are not reused.

## Heuristic pseudo-mapping (analyst-only, on demand)

Heuristic pseudo-mapping is an optional analyst navigation aid in the APK explorer's **Pseudo-map** tab. It is not generated during scan runs and is not part of the findings pipeline:

- Clicking **Generate pseudo-mapping** runs the read-only `apk_unmangler` heuristic against decompiled app sources.
- Output: `_decompiled/unmangled/report.md`, `pseudo_mapping.json`, and `pseudo_mapping.csv`.
- The report and mapping JSON are not seeded into the AI workspace and are never used for findings or validation.
- Suggestions are **inferred names, not the original developer mapping**. They are never applied to the APK, smali, manifest, or rebuilds.
- A real packaged or uploaded ProGuard/R8, Tiny, or Enigma mapping always takes precedence and skips the heuristic pass.

## Static checks

| Area | What is checked |
|---|---|
| Manifest posture | Package, version, SDK levels, debuggable, allowBackup, cleartext traffic, network security config |
| Exported components | Activities, services, receivers, providers, exported flags, permissions, intent filters |
| Permissions | Requested and dangerous permissions |
| Signing | Certificate inventory and signing posture |
| DEX strings | URLs, hosts, secrets, API endpoints, and suspicious strings |
| Cleartext endpoints | HTTP URLs and cleartext host references |
| Native inventory | Native libraries and architectures |
| Sensitive artifacts | Keys, databases, backups, and credential files in the package |
| Application defenses | Packers, anti-debug, anti-VM, root detection, certificate pinning, native checks, compilers, and obfuscation |
| PairIP/licensing | Detects Google Play PairIP protection that prevents the app from rendering outside a licensed Play environment |

## Application defenses

The APK analyzer fingerprints analysis-resistance controls and reports them as an inventory, not as vulnerabilities:

- **Packers:** DexGuard, Bangcle, Qihoo, Tencent, Alibaba, Ijiami, Legu, Baidu, APKProtect, UPX
- **Anti-debug:** `Debug.isDebuggerConnected`, `TracerPid`, `ptrace`
- **Anti-VM/emulator:** `Build.FINGERPRINT`, `Build.MODEL`, `Build.MANUFACTURER`, emulator/VM strings
- **Root detection:** RootBeer, Magisk, `su`, `test-keys`
- **Certificate pinning:** CertificatePinner, X509TrustManager, pinning indicators
- **Compilers:** R8, D8, Kotlin, Flutter, React Native, Unity
- **Obfuscation:** ProGuard/mapping and unreadable class names
- **Native defenses:** Frida, emulator, root, pinning, tamper, and integrity checks

Detection uses DEX strings plus native-library and container paths. It is a heuristic fingerprint, not a full APKiD structural clone; a packer that leaves no readable strings can still be missed.

The inventory appears in the report as **Application defenses** and in the review's APK live facts. Defense presence is also recorded as a report strength.

## opengrep and APK decompilation

opengrep does not scan the APK archive. Android-specific findings come from the APK analyzer: manifest,
DEX strings, secrets, components, native inventory, and configuration.

opengrep scans source files in the review workspace. For an APK, that means Java produced by JADX
decompilation. Every APK scan speed uses the full decoded source tree (`APK_SAST_DECOMPILE=true` by
default) so deterministic source rules, opengrep, and AI validation see the same evidence. Setting
`APK_SAST_DECOMPILE=false` is reserved for controlled comparisons and skips APK source decoding; the
package still receives manifest/DEX findings.

AI validation batches use bounded tool-guidance defaults and supplied source excerpts:
`DISPOSITION_TOOL_BUDGET` (default 16 tool calls per batch) and `DISPOSITION_TIMEOUT_MS` (default 5 minutes)
control that stage separately from the main review budget.

## APK explorer

The **APK explorer** tab exposes:

- Decoded **manifest**.
- Decoded **resources** (`res/values`, `res/xml`, and assets).
- Container **files**.
- **Java** view (jadx).
- **Smali** view (apktool).

Decoding for completed reviews can be triggered on demand from the explorer and is cached in the review workspace; during an APK review the runner performs the full decode before analysis. Uploading a mapping rebuilds the Java tree with restored names when possible; the explorer banner shows the mapping file and whether it was applied.

Without a mapping, an obfuscated app offers an optional **Pseudo-map** tab. The analyst can click **Generate pseudo-mapping** to produce inferred class/method/field suggestions under `_decompiled/unmangled/` and inline hints in the Java file list and preview. These hints are analyst-only and are never used for findings or validation.

## Components

Component data is used by the Android scanning modules and the device Components tab. You can:

- List activities, services, receivers, and providers.
- See exported/permission metadata.
- Launch exported components.
- Fuzz exported components by kind.

## Package name resolution

The review stores the detected package in `partial.apk.package`. Device component scans and install actions resolve the package from there, so a completed APK review does not require copy/pasting the package name.

## PairIP and licensed apps

Some Play-protected apps use PairIP licensing. They may show a “Something went wrong / Check that Google Play is enabled” screen on an emulator that cannot pass the license check.

For dynamic testing, HelioScan detects `com/pairip` in the APK and prepends `pairipfix.js` to Frida module chains. The hooks install synchronously before the app resumes and suppress the V2/V3 license flow; the runner then keeps the instrumented process sticky across modules. This works on the rooted test emulator when the license flow is reachable. If the build uses a server-enforced gate that still rejects the emulator, install the licensed Play build on a Play-enabled device or sign in to Google Play on the Play Store emulator, then rerun the dynamic test.

## Static vs dynamic

Static assessment reports what is in the package. Dynamic testing confirms runtime behavior on an emulator/device. Use [[Dynamic Android Scanning]] for runtime checks.

## Related pages

- [[Dynamic Android Scanning]]
- [[iOS Review]]
- [[Findings and Reports]]
- [[Troubleshooting]]
