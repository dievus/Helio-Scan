# iOS Review

HelioScan statically assesses iOS packages and iOS source trees. Packages are never installed or executed.

**Dynamic iOS testing is not available in this build.** There is no iOS emulator or device runner. Runtime-only MASTG tests and manual PoCs are marked unavailable or skipped rather than reported as completed.

## Supported inputs

| Input | Static assessment |
|---|---|
| `.ipa` | Yes |
| ZIP containing an `.app` bundle | Yes |
| `.app` folder upload | Yes |
| iOS source tree with a top-level `.xcodeproj`, `Podfile`, `Package.swift`, `Cartfile`, or Swift/Objective-C sources | Yes |

A mixed repository with a small nested iOS demo or fixture is not classified as an iOS source tree. Move the iOS sources to the upload root, or upload the iOS project folder directly.

When uploading an `.ipa`, you can also attach an optional **Companion source** ZIP or folder. The IPA remains authoritative for shipping posture while the companion project source is added to the workspace for readable static and AI review (source review lanes activate alongside the iOS package lanes).

An App Store IPA is often FairPlay-encrypted. The package, plists, frameworks, and extensions can still be inventoried, but Mach-O strings and symbols are limited. Use a decrypted IPA for complete binary coverage.

## What is assessed

### Bundle and identity

- Bundle identifier, display name, version, build, minimum OS, SDK, platform, and device families
- Frameworks, app extensions, Watch apps, and `iTunesMetadata.plist`
- Bundle/profile consistency and team identifiers

### Info.plist posture

- App Transport Security (ATS)
  - `NSAllowsArbitraryLoads`
  - `NSAllowsArbitraryLoadsInWebContent`
  - `NSAllowsLocalNetworking`
  - `NSExceptionDomains`
  - insecure HTTP exceptions
  - minimum TLS overrides
- Custom URL schemes and query schemes
- Universal links and associated domains
- Document types and UTIs
- `UIFileSharingEnabled` and `LSSupportsOpeningDocumentsInPlace`
- Background modes
- Privacy usage strings for camera, microphone, location, contacts, photos, Face ID, tracking, and related APIs
- `ITSAppUsesNonExemptEncryption`

### Signing and provisioning

- Embedded `mobileprovision` profiles and profile type: development, ad hoc, enterprise, or distribution
- Expiration and provisioned-device count
- `get-task-allow`
- `application-identifier` and bundle/profile mismatch
- App groups, keychain groups, associated domains, push environment, iCloud, and network-extension entitlements
- `_CodeSignature/CodeResources` and Mach-O code-signature presence
- FairPlay encryption indication

Code-signing presence is checked, but Apple trust and the CMS signature are **not** cryptographically verified. A present code signature is not proof that Apple would accept the build.

### Mach-O hardening

When `lief` is installed in the API image:

- Architectures and FAT/thin layout
- PIE
- Stack canary
- ARC
- Code signature presence
- Encryption/FairPlay indication
- Embedded libraries, rpaths, SDK, and platform

### Managed assemblies

.NET MAUI, Xamarin, and Unity packages often ship managed `.dll` and `.exe` assemblies beside the Mach-O launcher. HelioScan extracts printable UTF-8 and UTF-16 strings from those assemblies and checks them for:

- Credentials, JWTs, private keys, and provider API keys
- HTTP endpoints, cloud hosts, and private IPs
- Client IDs, tenant IDs, resource IDs, authorities, and other configuration identifiers
- Weak crypto, logging APIs, and common runtime calls

Configuration identifiers are reported as **medium** findings and real credential matches as **high** findings. Extracted values are stored in the Vault, while the report shows redacted evidence only.

Managed assemblies are scanned as string and metadata evidence, not decompiled IL. Use a .NET decompiler such as `ilspycmd` for control-flow review.

### Frameworks and extensions

- Embedded framework names, bundle identifiers, versions, and minimum OS
- Third-party SDK and tracker inventory
- `.appex` extension point, principal class, and activation rule
- Shared app groups and keychain access groups

### Privacy manifest

- `PrivacyInfo.xcprivacy` presence
- Tracking flag and tracking domains
- Collected data types
- Required-reason API declarations
- Cross-check against tracking, `UserDefaults`, SQLite/CoreData, and advertising identifiers

### Code, strings, and secrets

- URLs, hosts, IPs, loopback/private endpoints, and HTTP URLs
- Embedded credential patterns and private keys
- Weak crypto: MD5, SHA-1, DES/3DES, RC4, ECB
- Insecure randomness
- Keychain accessibility classes
- File protection classes
- `UserDefaults`, SQLite/CoreData, and pasteboard usage
- Logging APIs
- `UIWebView` and `WKWebView` bridges
- Dynamic loading and runtime class lookup
- Biometric APIs
- Tracking and ATT/IDFA APIs

### Application defenses

Reported as positive controls and inventory, not vulnerabilities:

- Jailbreak detection
- Anti-debug (`ptrace`, `PT_DENY_ATTACH`, `sysctl`)
- Anti-simulator/anti-VM checks
- Anti-tamper and code-signature checks
- Frida, Cycript, Substrate, and Substitute detection
- Certificate pinning
- Obfuscation and packers such as iXGuard, Arxan, SwiftShield, and Obfuscator-LLVM
- FairPlay encryption

## Findings

Common deterministic findings include:

- ATS arbitrary loads or insecure exception domains
- Obsolete TLS in an ATS exception
- `get-task-allow` enabled
- Expired provisioning profile
- Bundle/profile mismatch
- Missing code-signature metadata
- File sharing or open-in-place enabled
- Always-accessible or after-first-unlock keychain items
- `NSFileProtectionNone`
- Deprecated `UIWebView`
- WebView JavaScript bridge
- Weak crypto or insecure randomness
- Embedded HTTP endpoints, private IPs, or credentials
- Tracking APIs without an ATT usage description
- Missing privacy manifest when relevant APIs are present
- No pinning indicators when HTTPS endpoints are present

Binary-string findings are heuristic and marked `needs_validation`. Validate them against the built package before treating them as exploitable.

## iOS explorer

The **iOS explorer** tab exposes:

- Info.plist posture
- Entitlements and app groups
- Frameworks and extensions
- Managed assemblies, string/config counts, and redacted configuration values
- Package file tree
- File preview and download

Binary plists and Mach-O files are shown as binary in the preview; use the download action for offline tools such as `plutil`, `codesign`, `otool`, or `class-dump`.

## Coverage and MASTG

The report includes:

- iOS assessment section
- Mach-O hardening table
- Managed assembly table with redacted configuration values
- Framework and extension inventory
- Application-defenses panel
- iOS MASTG coverage with MASVS categories

iOS MASTG tests are curated from the current OWASP MASTG iOS index. Deprecated v1 tests are not used. Tests that require a running app are marked **Not available - no iOS runner**; they are not counted as completed static coverage.

## Demo fixtures

Safe synthetic fixtures live in the repository:

- `demo/ios/HelioScan-Demo-Vulnerable.ipa`
- `demo/ios/HelioScan-Demo-Hardened.ipa`
- `demo/ios/DemoSource/` (iOS source tree)
- `demo/ios/generate-demo-ipa.py`
- `demo/ios/README.md`

The IPAs contain a minimal inert Mach-O header and string table, not executable app code. They are intended to exercise the static pipeline, findings, report, and explorer.

## Workflow

1. Open a project and upload an `.ipa`, zipped `.app`, or iOS source folder.
2. Start the scan.
3. Open the **iOS explorer** tab for package files and posture.
4. Review the Findings tab and the HTML report.
5. Use the report's manual PoC commands only on an authorized macOS analysis host.

## Limitations

- No iOS dynamic runner, emulator, Frida, or device testing.
- No cryptographic verification of Apple code signing.
- FairPlay-encrypted binaries limit Mach-O coverage.
- Managed assemblies are scanned as strings and metadata, not decompiled IL.
- Swift/Objective-C symbols may be stripped or obfuscated.
- Entitlement findings from a provisioning profile describe the profile, not necessarily the signed binary's runtime entitlements.
- Privacy manifest checks are declarative and static.
- Binary string matches can be false positives; validate against the built package.

## Related pages

- [[Static Review]]
- [[Configuration]]
- [[Findings and Reports]]
- [[Troubleshooting]]
- [[Architecture]]
