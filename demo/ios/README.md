# iOS demo fixtures

These are safe synthetic IPA files for exercising the static iOS assessment.
They contain no executable code. The Mach-O file is a minimal header plus a
string table so the analyzer can test binary metadata and string signatures
without running anything.

| File | Purpose |
| --- | --- |
| `HelioScan-Demo-Vulnerable.ipa` | ATS arbitrary loads, insecure exception domains, expired development profile with `get-task-allow`, file sharing, weak keychain/file protection, UIWebView bridge, weak crypto, HTTP/loopback endpoints, tracking without ATT, privacy manifest with tracking, embedded demo secrets, and defense indicators. |
| `HelioScan-Demo-Hardened.ipa` | Strict ATS, distribution profile, no debug entitlement, privacy manifest, keychain/file protection, pinning, jailbreak/anti-debug/anti-simulator/Frida detection, and no weak crypto or secrets. |
| `DemoSource/` | iOS source-tree fixture with Info.plist, entitlements, PrivacyInfo.xcprivacy, Swift, CocoaPods and SPM manifests. Upload the folder to exercise source-mode iOS assessment. |

Regenerate them with:

```bash
python3 demo/ios/generate-demo-ipa.py
```

Upload either `.ipa` through the normal package upload flow. The iOS explorer
and report read the package statically; nothing is installed or executed.

The binary file only carries a small string table. A real Mach-O from a real
app gives richer symbol and hardening data. If `lief` is installed in the API
container, the fixture binary is parsed for architecture, PIE, NX, code
signature and encryption metadata.
