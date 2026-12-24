#!/usr/bin/env python3
"""Static iOS package assessment.

Parses IPA/APP bundles without installing or executing them. Outputs one JSON
document on stdout. Raw secret values are written to a 0600 side channel and
only redacted values appear in stdout and evidence files.
"""

import json
import os
import plistlib
import re
import shutil
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

MAX_ENTRIES = 12000
MAX_FILE_ENTRIES = 3000
MAX_PLIST_BYTES = 8 * 1024 * 1024
MAX_BINARY_BYTES = int(os.environ.get("IOS_MAX_BINARY_BYTES", str(256 * 1024 * 1024)))
MAX_STRINGS = 200000
MAX_STRING_LENGTH = 2000
MAX_URLS = 80
MAX_SECRET_HITS = 20
MAX_CONFIG_HITS = int(os.environ.get("IOS_MAX_CONFIG_HITS", "40"))
MAX_MANAGED_ASSEMBLIES = int(os.environ.get("IOS_MAX_MANAGED_ASSEMBLIES", "600"))
MAX_MANAGED_BYTES = int(os.environ.get("IOS_MAX_MANAGED_BYTES", str(512 * 1024 * 1024)))
MANAGED_STRING_LIMIT = int(os.environ.get("IOS_MANAGED_STRING_LIMIT", "60000"))
MAX_EVIDENCE_STRINGS = 2000
MAX_CLASS_NAMES = 1200

EVIDENCE_FILES = {
    "assessment": "ios-assessment.txt",
    "info_plist": "ios-info-plist.txt",
    "entitlements": "ios-entitlements.txt",
    "strings": "ios-strings.txt",
}

URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
PRIVATE_IP_RE = re.compile(r"^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)")
IGNORED_URL_HOSTS = {
    "www.w3.org", "schemas.android.com", "ns.adobe.com", "xmlpull.org",
    "www.xmlpull.org", "json-schema.org", "schemas.xmlsoap.org", "www.apache.org",
    "developer.apple.com", "apple.com", "www.apple.com",
}

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe secret key", re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("Generic secret", re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|password|passwd|pwd|token)\b[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_./+=-]{12,})")),
]

# Configuration identifiers and endpoints often shipped in .NET/MAUI assemblies.
# They are not always secrets, but they are useful attack-surface evidence and
# are reported separately from credential findings.
MANAGED_CONFIG_PATTERNS = [
    ("Client ID", re.compile(r"(?i)client[_-]?id[A-Za-z0-9_-]*\b[\"']?\s*[:=]\s*[\"']?([0-9a-fA-F-]{16,})")),
    ("Tenant ID", re.compile(r"(?i)tenant[_-]?id[A-Za-z0-9_-]*\b[\"']?\s*[:=]\s*[\"']?([0-9a-fA-F-]{16,})")),
    ("Resource ID", re.compile(r"(?i)resource[_-]?id[A-Za-z0-9_-]*\b[\"']?\s*[:=]\s*[\"']?([^\s\"',}]{8,})")),
    ("API endpoint", re.compile(r"(?i)[A-Za-z0-9_]*(?:url|uri|endpoint|authority)[A-Za-z0-9_]*\b[\"']?\s*[:=]\s*[\"']?(https?://[^\"'\s,}]+)")),
    ("Managed credential", re.compile(r"(?i)(?:credential|account|subscription|instrumentation|access)[_-]?(?:key|secret|token|password)[A-Za-z0-9_-]*\b[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_./:+=-]{12,})")),
]

MANAGED_INTEREST_RE = re.compile(
    r"(?i)(?:https?://|api|secret|token|password|passwd|pwd|client|tenant|resource|authority|"
    r"credential|endpoint|connection|instrument|account|subscription|access[_-]?key|"
    r"NSLog|os_log|print\(|UserDefaults|Aes|MD5|SHA1|DES|RC4|ECB|"
    r"AKIA|AIza|sk_(?:live|test)|ghp_|xox|eyJ|BEGIN [A-Z ]*PRIVATE KEY)"
)

WEAK_CRYPTO = [
    "CC_MD5", "CC_SHA1", "kCCHmacAlgMD5", "kCCHmacAlgSHA1",
    "kCCAlgorithmDES", "kCCAlgorithm3DES", "kCCAlgorithmRC4",
    "kCCOptionECBMode", "CCCryptorCreate", "SHA1", "MD5",
]

API_NEEDLES = {
    "insecure_random": ("rand(", "random(", "srand(", "arc4random_uniform", "drand48"),
    "keychain": ("SecItemAdd", "SecItemCopyMatching", "SecItemUpdate", "SecItemDelete", "kSecClass"),
    "keychain_accessible_always": ("kSecAttrAccessibleAlways", "kSecAttrAccessibleAlwaysThisDeviceOnly"),
    "keychain_after_first_unlock": ("kSecAttrAccessibleAfterFirstUnlock",),
    "keychain_when_unlocked": ("kSecAttrAccessibleWhenUnlocked",),
    "file_protection_none": ("NSFileProtectionNone",),
    "file_protection_complete": ("NSFileProtectionComplete",),
    "pasteboard": ("UIPasteboard", "generalPasteboard", "setString:", "stringWithContentsOfURL"),
    "logging": ("NSLog", "os_log", "os_log_with_type", "print("),
    "uiwebview": ("UIWebView",),
    "wkwebview": ("WKWebView", "WKUserContentController", "addScriptMessageHandler", "WKScriptMessageHandler"),
    "javascript_bridge": ("addScriptMessageHandler", "WKScriptMessageHandler", "evaluateJavaScript", "javaScriptEnabled"),
    "load_file_url": ("loadFileURL", "allowingReadAccessToURL", "loadHTMLString"),
    "dynamic_loading": ("dlopen", "dlsym", "NSClassFromString", "objc_getClass", "performSelector"),
    "biometric": ("LAContext", "evaluatePolicy", "LAPolicyDeviceOwnerAuthentication"),
    "tracking": ("ATTrackingManager", "ASIdentifierManager", "advertisingIdentifier", "NSUserTrackingUsageDescription"),
    "sqlite": ("sqlite3_open", "sqlite3_exec", "NSPersistentStore", "NSManagedObjectContext"),
    "user_defaults": ("NSUserDefaults", "standardUserDefaults"),
    "url_session": ("NSURLSession", "URLSession", "NSURLConnection"),
    "trust_evaluation": ("SecTrustEvaluate", "SecTrustEvaluateWithError", "SecTrustSetAnchorCertificates", "SecTrustSetVerifyDate"),
    "pinning": ("TrustKit", "AFSecurityPolicy", "ServerTrustPolicy", "CertificatePinner", "SecPin", "publicKeyPIN", "sslPinning"),
    "jailbreak_detection": ("Cydia", "Sileo", "Substrate", "Substitute", "libhooker", "/bin/bash", "/usr/sbin/sshd", "/Applications/Cydia.app", "cydia://", "sileo://", "var/jb", "rootless"),
    "anti_debug": ("PT_DENY_ATTACH", "ptrace", "sysctl", "KERN_PROC", "P_TRACED", "isDebuggerAttached", "getppid"),
    "anti_vm": ("TARGET_OS_SIMULATOR", "SIMULATOR_DEVICE_NAME", "SIMULATOR_UDID", "x86_64", "i386", "hw.machine", "hw.model"),
    "anti_tamper": ("SecCodeCheckValidity", "SecStaticCodeCreateWithPath", "code signature", "LC_CODE_SIGNATURE", "__RESTRICT", "get-task-allow"),
    "frida_detection": ("frida", "gum-js-loop", "linjector", "27042", "cycript", "CydiaSubstrate", "MSHookFunction", "SSLKillSwitch"),
    "ssl_pinning": ("TrustKit", "AFSecurityPolicy", "ServerTrustPolicy", "SecTrustEvaluate", "pinning"),
    "webview_bridge": ("addScriptMessageHandler", "WKScriptMessageHandler", "evaluateJavaScript", "postMessage"),
    "background_location": ("CLLocationManager", "startUpdatingLocation", "allowsBackgroundLocationUpdates"),
    "camera": ("AVCaptureSession", "AVCaptureDevice"),
    "microphone": ("AVAudioRecorder", "AVAudioSession"),
    "contacts": ("CNContactStore", "ABAddressBook"),
    "photos": ("PHPhotoLibrary", "UIImagePickerController"),
    "health": ("HKHealthStore",),
    "bluetooth": ("CBCentralManager", "CBPeripheralManager"),
}

TRACKER_PREFIXES = {
    "Firebase": ("firebase",),
    "Facebook": ("facebook", "fbsdk"),
    "Google Analytics": ("googleanalytics", "google analytics"),
    "Adjust": ("adjust",),
    "AppsFlyer": ("appsflyer",),
    "Branch": ("branch.io", "branchmetrics"),
    "Mixpanel": ("mixpanel",),
    "Amplitude": ("amplitude",),
    "Segment": ("segment.io", "analytics-ios"),
    "Braze": ("braze", "appboy"),
    "OneSignal": ("onesignal",),
    "Sentry": ("sentry",),
    "Datadog": ("datadog",),
    "New Relic": ("newrelic",),
    "Bugsnag": ("bugsnag",),
    "Crashlytics": ("crashlytics",),
    "TikTok": ("bytedance", "tiktok"),
    "Unity Ads": ("unityads",),
    "AppLovin": ("applovin",),
    "ironSource": ("ironsource",),
    "Vungle": ("vungle",),
    "Chartboost": ("chartboost",),
    "AdMob": ("admob", "googlemobileads"),
    "Mapbox": ("mapbox",),
}

PACKER_PATTERNS = {
    "iXGuard": ("ixguard",),
    "Arxan": ("arxan", "guardit"),
    "SwiftShield": ("swiftshield",),
    "Obfuscator-LLVM": ("obfuscator-llvm", "ollvm", "bogus control flow"),
    "DexGuard": ("dexguard",),
    "LLVM Obfuscator": ("llvm obfuscator",),
}

PLIST_USAGE_KEYS = {
    "camera": "NSCameraUsageDescription",
    "microphone": "NSMicrophoneUsageDescription",
    "contacts": "NSContactsUsageDescription",
    "photos": "NSPhotoLibraryUsageDescription",
    "location": "NSLocationWhenInUseUsageDescription",
    "health": "NSHealthShareUsageDescription",
    "bluetooth": "NSBluetoothAlwaysUsageDescription",
    "tracking": "NSUserTrackingUsageDescription",
    "faceid": "NSFaceIDUsageDescription",
}


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def iso(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat()
    return str(value)


def redact(value, kind):
    text = str(value or "")
    if kind == "Private key":
        return "private key block"
    if len(text) <= 10:
        return f"{text[:2]}…"
    return f"{text[:4]}…{text[-2:]}"


def redact_for_output(value):
    text = str(value or "")
    if not text:
        return ""
    if len(text) <= 8:
        return "…"
    return f"{text[:4]}…{text[-4:]}"


def write_secrets_file(path, secret_hits):
    if not path:
        return
    payload = [
        {"type": hit.get("type"), "kind": hit.get("kind"), "source": hit.get("source"), "value": hit.get("value"), "redacted": hit.get("redacted")}
        for hit in secret_hits or []
    ]
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False)
    except Exception:
        try:
            os.close(fd)
        except Exception:
            pass


def evidence_dir_for(path):
    configured = os.environ.get("IOS_EVIDENCE_DIR")
    if configured:
        return os.path.abspath(configured)
    return os.path.join(os.path.dirname(os.path.abspath(path)), ".review-evidence")


def plist_from_bytes(data):
    if not data or len(data) > MAX_PLIST_BYTES:
        return None
    try:
        value = plistlib.loads(data)
        return value if isinstance(value, dict) else None
    except Exception:
        return None


def profile_plist_from_bytes(data):
    if not data:
        return None
    if len(data) > MAX_PLIST_BYTES:
        return None
    # Provisioning profiles are CMS-wrapped. The plist payload is normally
    # XML and can be extracted without validating the CMS signature.
    start = data.find(b"<?xml")
    end = data.find(b"</plist>", start if start >= 0 else 0)
    if start >= 0 and end >= 0:
        return plist_from_bytes(data[start:end + len(b"</plist>")])
    return plist_from_bytes(data)


def read_trimmed(value, limit=300):
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)[:limit]
    text = str(value if value is not None else "")
    return text[:limit]


def collect_urls(text, urls):
    if len(urls) >= MAX_URLS:
        return
    for raw in URL_RE.findall(text):
        try:
            parsed = urlsplit(raw)
        except ValueError:
            continue
        host = (parsed.hostname or "").lower()
        if not host or host in IGNORED_URL_HOSTS:
            continue
        entry = {"scheme": parsed.scheme.lower(), "host": host, "path": (parsed.path or "")[:120]}
        key = (entry["scheme"], entry["host"], entry["path"])
        if not any((item["scheme"], item["host"], item["path"]) == key for item in urls):
            urls.append(entry)
        if len(urls) >= MAX_URLS:
            break


def collect_secrets(text, source, secret_hits):
    if len(secret_hits) >= MAX_SECRET_HITS:
        return
    for kind, pattern in SECRET_PATTERNS:
        match = pattern.search(text)
        if not match:
            continue
        value = match.group(0)[:2000]
        if any(item["type"] == kind and item["source"] == source for item in secret_hits):
            continue
        secret_hits.append({
            "type": kind,
            "kind": "secret",
            "redacted": redact(value, kind),
            "value": value,
            "source": source,
        })
        if len(secret_hits) >= MAX_SECRET_HITS:
            break


def scan_text(text, source, api_hits, urls, secret_hits, string_hits=None, class_names=None):
    if not text:
        return
    collect_urls(text, urls)
    collect_secrets(text, source, secret_hits)
    lowered = text.lower()
    for key, needles in API_NEEDLES.items():
        if any(needle.lower() in lowered for needle in needles):
            api_hits[key] = True
    for name, needles in TRACKER_PREFIXES.items():
        if any(needle in lowered for needle in needles):
            api_hits["trackers"].add(name)
    for key, needles in PACKER_PATTERNS.items():
        if any(needle in lowered for needle in needles):
            api_hits["packers"].add(key)
    for needle in WEAK_CRYPTO:
        if needle.lower() in lowered:
            api_hits["weak_crypto"].add(needle)
    for value in IP_RE.findall(text):
        api_hits["ip_addresses"].add(value)
        if PRIVATE_IP_RE.match(value):
            api_hits["private_ips"].add(value)
    if "-----BEGIN " in text and "PRIVATE KEY-----" in text:
        api_hits["private_key"] = True
    if class_names is not None:
        for match in re.findall(r"(?:^|[_\"'\s])([A-Z][A-Za-z0-9_]{3,}(?:Controller|Manager|Service|Store|Client|Handler|Delegate|Helper|Model|View))", text):
            if len(class_names) >= MAX_CLASS_NAMES:
                break
            if match not in class_names:
                class_names.append(match)
    if string_hits is not None and len(string_hits) < MAX_EVIDENCE_STRINGS:
        reasons = []
        for key, needles in API_NEEDLES.items():
            matched = next((needle for needle in needles if needle.lower() in lowered), None)
            if matched:
                reasons.append(f"api:{key}={matched}")
        for name, needles in TRACKER_PREFIXES.items():
            matched = next((needle for needle in needles if needle in lowered), None)
            if matched:
                reasons.append(f"tracker:{name}={matched}")
        for needle in WEAK_CRYPTO:
            if needle.lower() in lowered:
                reasons.append(f"weak_crypto:{needle}")
        for kind, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                reasons.append(f"secret:{kind}")
        if URL_RE.search(text):
            reasons.append("url")
        if reasons:
            string_hits.append({
                "source": source,
                "index": len(string_hits) + 1,
                "reasons": reasons[:6],
                "value": text[:MAX_STRING_LENGTH],
            })


def extract_printable_strings(data, limit=MAX_STRINGS):
    values = []
    # ASCII and UTF-8 runs. This is deliberately simple and bounded; it is not
    # a replacement for a proper Mach-O string table parser.
    for match in re.finditer(rb"[\x20-\x7e]{4,}", data):
        if len(values) >= limit:
            break
        try:
            values.append(match.group(0).decode("utf-8", "ignore")[:MAX_STRING_LENGTH])
        except Exception:
            continue
    # UTF-16LE runs common in Swift/CFString metadata.
    for match in re.finditer(rb"(?:[\x20-\x7e]\x00){4,}", data):
        if len(values) >= limit:
            break
        try:
            values.append(match.group(0).decode("utf-16le", "ignore")[:MAX_STRING_LENGTH])
        except Exception:
            continue
    return values


def collect_managed_config(text, source, config_hits):
    if len(config_hits) >= MAX_CONFIG_HITS:
        return
    for label, pattern in MANAGED_CONFIG_PATTERNS:
        for match in pattern.finditer(text):
            value = (match.group(1) if match.lastindex else match.group(0)).strip()
            if not value or len(value) < 8:
                continue
            if value.lower() in {"null", "none", "true", "false", "undefined"}:
                continue
            if any(item["type"] == label and item["source"] == source and item["value"] == value for item in config_hits):
                continue
            config_hits.append({
                "type": label,
                "kind": "config",
                "redacted": redact(value, label),
                "value": value,
                "source": source,
            })
            if len(config_hits) >= MAX_CONFIG_HITS:
                return


def scan_managed_assemblies(archive, app_prefix, api_hits, urls, secret_hits, string_hits, class_names, config_hits):
    """Scan .NET/MAUI .dll and .exe assemblies for strings and config values."""
    assemblies = []
    total_bytes = 0
    for info_entry in archive.infolist():
        name = info_entry.filename
        lower = name.lower()
        if not app_prefix or not name.startswith(app_prefix + "/"):
            continue
        if not lower.endswith((".dll", ".exe")):
            continue
        if len(assemblies) >= MAX_MANAGED_ASSEMBLIES or total_bytes + info_entry.file_size > MAX_MANAGED_BYTES:
            break
        try:
            data = archive.read(name)
        except KeyError:
            continue
        if len(data) > MAX_BINARY_BYTES:
            continue
        total_bytes += len(data)
        before_secrets = len(secret_hits)
        before_config = len(config_hits)
        strings = extract_printable_strings(data, limit=MANAGED_STRING_LIMIT)
        for value in strings:
            if not MANAGED_INTEREST_RE.search(value):
                continue
            scan_text(value, name, api_hits, urls, secret_hits, string_hits, class_names)
            collect_managed_config(value, name, config_hits)
        assemblies.append({
            "path": name,
            "size": len(data),
            "strings_scanned": len(strings),
            "secret_hits": len(secret_hits) - before_secrets,
            "config_hits": len(config_hits) - before_config,
        })
    return assemblies, total_bytes


def lief_binary_info(path, data):
    info = {
        "architectures": [],
        "pie": None,
        "stack_canary": None,
        "nx_stack": None,
        "arc": None,
        "encrypted": None,
        "code_signature": None,
        "restrict": None,
        "rpaths": [],
        "libraries": [],
        "sdk": None,
        "platform": None,
        "parse_error": None,
    }
    try:
        import lief  # type: ignore
    except Exception:
        info["parse_error"] = "LIEF is not installed; Mach-O headers were not parsed."
        return info
    temp_dir = tempfile.mkdtemp(prefix="ios-lief-")
    temp_path = os.path.join(temp_dir, "binary")
    try:
        with open(temp_path, "wb") as handle:
            handle.write(data)
        parsed = lief.parse(temp_path)
        if parsed is None:
            info["parse_error"] = "LIEF did not recognize the Mach-O container."
            return info
        binaries = list(parsed.binaries) if hasattr(parsed, "binaries") else [parsed]
        for binary in binaries:
            header = getattr(binary, "header", None)
            cpu = getattr(header, "cpu_type", None)
            if cpu is not None:
                info["architectures"].append(str(cpu).split(".")[-1])
            for attr in ("has_pie", "is_pie"):
                if hasattr(binary, attr) and getattr(binary, attr) is not None:
                    info["pie"] = bool(getattr(binary, attr))
            for attr in ("has_nx_stack", "has_nx"):
                if hasattr(binary, attr) and getattr(binary, attr) is not None:
                    info["nx_stack"] = bool(getattr(binary, attr))
            for attr in ("has_code_signature", "code_signature"):
                if hasattr(binary, attr):
                    value = getattr(binary, attr)
                    if isinstance(value, bool):
                        info["code_signature"] = value
                        break
                    if value is not None:
                        info["code_signature"] = True
                        break
            for attr in ("has_encryption_info", "encryption_info"):
                if hasattr(binary, attr) and getattr(binary, attr) is not None:
                    value = getattr(binary, attr)
                    if isinstance(value, bool):
                        info["encrypted"] = value
                    else:
                        crypt_id = getattr(value, "crypt_id", None)
                        if crypt_id is not None:
                            info["encrypted"] = int(crypt_id) != 0
            libraries = getattr(binary, "libraries", None)
            if libraries:
                for library in libraries:
                    name = getattr(library, "name", None) or str(library)
                    if name and name not in info["libraries"]:
                        info["libraries"].append(name)
            for command in getattr(binary, "commands", []) or []:
                command_name = getattr(command, "command", None) or command.__class__.__name__
                if "RPATH" in str(command_name).upper():
                    path_value = getattr(command, "path", None)
                    if path_value and path_value not in info["rpaths"]:
                        info["rpaths"].append(path_value)
                if "BUILD_VERSION" in str(command_name).upper():
                    sdk_value = getattr(command, "sdk", None)
                    if isinstance(sdk_value, (list, tuple)):
                        sdk_value = ".".join(str(part) for part in sdk_value)
                    info["sdk"] = str(sdk_value or info["sdk"] or "") or None
                    platform_value = getattr(command, "platform", None)
                    if platform_value is not None:
                        platform_value = str(platform_value).split(".")[-1].lower()
                    info["platform"] = str(platform_value or info["platform"] or "") or None
            sections = getattr(binary, "sections", []) or []
            section_names = {str(getattr(section, "name", "")) for section in sections}
            info["restrict"] = "__RESTRICT" in section_names or info["restrict"]
        # LIEF's imported symbols are a useful proxy for stack canaries/ARC.
        imports = set()
        for binary in binaries:
            for symbol in getattr(binary, "imported_symbols", []) or []:
                name = getattr(symbol, "name", None) or str(symbol)
                imports.add(name)
        info["stack_canary"] = any("stack_chk" in name for name in imports)
        info["arc"] = any("objc_release" in name or "objc_retain" in name for name in imports)
        info["architectures"] = sorted(set(info["architectures"]))
    except Exception as exc:
        info["parse_error"] = f"Mach-O parse failed: {str(exc)[:300]}"
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
    return info


def is_macho(data):
    if not data or len(data) < 4:
        return False
    return data[:4] in (
        b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce",
        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
    )


def empty_api_hits():
    return {
        "trackers": set(),
        "packers": set(),
        "weak_crypto": set(),
        "ip_addresses": set(),
        "private_ips": set(),
        "urls": [],
        "secret_hits": [],
        **{key: False for key in API_NEEDLES},
    }


def parse_profiles(raw_profiles):
    profiles = []
    for name, data in raw_profiles:
        parsed = profile_plist_from_bytes(data)
        if not parsed:
            profiles.append({"path": name, "error": "Could not parse the provisioning profile plist."})
            continue
        entitlements = parsed.get("Entitlements") if isinstance(parsed.get("Entitlements"), dict) else {}
        provisioned = parsed.get("ProvisionedDevices") if isinstance(parsed.get("ProvisionedDevices"), list) else []
        teams = parsed.get("TeamIdentifier") if isinstance(parsed.get("TeamIdentifier"), list) else []
        expiration = parsed.get("ExpirationDate")
        expired = False
        if isinstance(expiration, datetime):
            expired = expiration.astimezone(timezone.utc) < datetime.now(timezone.utc)
        if parsed.get("ProvisionsAllDevices"):
            profile_type = "enterprise"
        elif provisioned:
            profile_type = "development" if entitlements.get("get-task-allow") else "ad hoc"
        elif entitlements.get("get-task-allow"):
            profile_type = "development"
        else:
            profile_type = "distribution"
        profiles.append({
            "path": name,
            "name": parsed.get("Name"),
            "uuid": parsed.get("UUID"),
            "team_id": teams[0] if teams else None,
            "application_identifier": entitlements.get("application-identifier"),
            "type": profile_type,
            "expires": iso(expiration),
            "expired": expired,
            "provisioned_device_count": len(provisioned),
            "get_task_allow": bool(entitlements.get("get-task-allow")),
            "provisions_all_devices": bool(parsed.get("ProvisionsAllDevices")),
            "beta_reports_active": bool(parsed.get("beta-reports-active")),
            "entitlements": entitlements,
        })
    return profiles


def merge_entitlements(profiles, file_entitlements):
    merged = {}
    sources = []
    for profile in profiles:
        if isinstance(profile.get("entitlements"), dict):
            merged.update(profile["entitlements"])
            sources.append({"source": profile["path"], "kind": "profile"})
    for entry in file_entitlements:
        if isinstance(entry.get("values"), dict):
            merged.update(entry["values"])
            sources.append({"source": entry["path"], "kind": "file"})
    return merged, sources


def parse_frameworks(archive, prefix):
    frameworks = []
    if not archive:
        return frameworks
    for info in archive.infolist():
        name = info.filename
        if not name.startswith(prefix) or not name.endswith("/Info.plist"):
            continue
        if "/Frameworks/" not in name and "/PlugIns/" not in name:
            continue
        data = archive.read(info)[:MAX_PLIST_BYTES]
        plist = plist_from_bytes(data)
        if not plist:
            continue
        path = name.rsplit("/Info.plist", 1)[0]
        if "/Frameworks/" in name:
            kind = "framework"
        else:
            kind = "extension"
        frameworks.append({
            "path": path,
            "kind": kind,
            "name": os.path.basename(path),
            "bundle_id": plist.get("CFBundleIdentifier"),
            "version": plist.get("CFBundleShortVersionString") or plist.get("CFBundleVersion"),
            "min_os": plist.get("MinimumOSVersion"),
            "executable": plist.get("CFBundleExecutable"),
        })
    return frameworks


def parse_extensions(archive, prefix):
    extensions = []
    if not archive:
        return extensions
    for info in archive.infolist():
        name = info.filename
        if not name.startswith(prefix) or not name.endswith("/Info.plist"):
            continue
        if "/PlugIns/" not in name and "/Watch/" not in name:
            continue
        data = archive.read(info)[:MAX_PLIST_BYTES]
        plist = plist_from_bytes(data)
        if not plist:
            continue
        path = name.rsplit("/Info.plist", 1)[0]
        extension = plist.get("NSExtension") if isinstance(plist.get("NSExtension"), dict) else {}
        extensions.append({
            "path": path,
            "bundle_id": plist.get("CFBundleIdentifier"),
            "name": plist.get("CFBundleDisplayName") or plist.get("CFBundleName") or os.path.basename(path),
            "extension_point": extension.get("NSExtensionPointIdentifier"),
            "principal_class": extension.get("NSExtensionPrincipalClass"),
            "activation_rule": read_trimmed(extension.get("NSExtensionAttributes") or {}, 500),
        })
    return extensions


def parse_privacy(plist, path):
    if not isinstance(plist, dict):
        return None
    return {
        "path": path,
        "tracking": bool(plist.get("NSPrivacyTracking")),
        "tracking_domains": plist.get("NSPrivacyTrackingDomains") if isinstance(plist.get("NSPrivacyTrackingDomains"), list) else [],
        "collected_data_types": plist.get("NSPrivacyCollectedDataTypes") if isinstance(plist.get("NSPrivacyCollectedDataTypes"), list) else [],
        "accessed_api_types": plist.get("NSPrivacyAccessedAPITypes") if isinstance(plist.get("NSPrivacyAccessedAPITypes"), list) else [],
    }


def ats_summary(info):
    ats = info.get("NSAppTransportSecurity") if isinstance(info.get("NSAppTransportSecurity"), dict) else {}
    exceptions = ats.get("NSExceptionDomains") if isinstance(ats.get("NSExceptionDomains"), dict) else {}
    insecure_domains = []
    for domain, values in exceptions.items():
        if not isinstance(values, dict):
            continue
        if values.get("NSExceptionAllowsInsecureHTTPLoads") or values.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads"):
            insecure_domains.append(domain)
    return {
        "allows_arbitrary_loads": bool(ats.get("NSAllowsArbitraryLoads")),
        "allows_arbitrary_loads_in_web_content": bool(ats.get("NSAllowsArbitraryLoadsInWebContent")),
        "allows_local_networking": bool(ats.get("NSAllowsLocalNetworking")),
        "exception_domains": list(exceptions.keys())[:100],
        "insecure_exception_domains": insecure_domains[:100],
        "minimum_tls": sorted({str(values.get("NSExceptionMinimumTLSVersion")) for values in exceptions.values() if isinstance(values, dict) and values.get("NSExceptionMinimumTLSVersion")}),
    }


def info_summary(info):
    url_types = info.get("CFBundleURLTypes") if isinstance(info.get("CFBundleURLTypes"), list) else []
    schemes = []
    for item in url_types:
        if not isinstance(item, dict):
            continue
        for scheme in item.get("CFBundleURLSchemes") or []:
            if isinstance(scheme, str) and scheme not in schemes:
                schemes.append(scheme)
    document_types = info.get("CFBundleDocumentTypes") if isinstance(info.get("CFBundleDocumentTypes"), list) else []
    background = info.get("UIBackgroundModes") if isinstance(info.get("UIBackgroundModes"), list) else []
    queries = info.get("LSApplicationQueriesSchemes") if isinstance(info.get("LSApplicationQueriesSchemes"), list) else []
    usage = {key: info[key] for key in PLIST_USAGE_KEYS.values() if key in info}
    return {
        "bundle_id": info.get("CFBundleIdentifier"),
        "name": info.get("CFBundleDisplayName") or info.get("CFBundleName"),
        "version": info.get("CFBundleShortVersionString"),
        "build": info.get("CFBundleVersion"),
        "min_os": info.get("MinimumOSVersion"),
        "platform": info.get("DTPlatformName"),
        "sdk": info.get("DTSDKName") or info.get("DTPlatformVersion"),
        "device_families": info.get("UIDeviceFamily") if isinstance(info.get("UIDeviceFamily"), list) else [],
        "url_schemes": schemes,
        "query_schemes": queries[:100],
        "document_types": [item.get("CFBundleTypeName") or item.get("CFBundleTypeRole") for item in document_types if isinstance(item, dict)][:100],
        "background_modes": background,
        "usage_descriptions": usage,
        "file_sharing": bool(info.get("UIFileSharingEnabled")),
        "open_documents_in_place": bool(info.get("LSSupportsOpeningDocumentsInPlace")),
        "non_exempt_encryption": info.get("ITSAppUsesNonExemptEncryption"),
        "user_activity_types": info.get("NSUserActivityTypes") if isinstance(info.get("NSUserActivityTypes"), list) else [],
        "ats": ats_summary(info),
    }


def source_scan(root, api_hits, urls, secret_hits, string_hits, class_names):
    files = []
    total_bytes = 0
    for base, _dirs, names in os.walk(root):
        for name in names[:MAX_ENTRIES]:
            path = os.path.join(base, name)
            try:
                size = os.path.getsize(path)
                if size > MAX_BINARY_BYTES:
                    continue
                files.append(path)
                total_bytes += size
            except OSError:
                continue
    parsed_plists = []
    file_entitlements = []
    for path in files:
        lower = path.lower()
        if lower.endswith((".plist", ".entitlements", ".xcent", ".xcprivacy")):
            try:
                data = open(path, "rb").read(MAX_PLIST_BYTES)
            except OSError:
                continue
            plist = plist_from_bytes(data)
            if plist is not None:
                parsed_plists.append({"path": os.path.relpath(path, root).replace(os.sep, "/"), "values": plist})
                if lower.endswith((".entitlements", ".xcent")):
                    file_entitlements.append(parsed_plists[-1])
        elif lower.endswith((".swift", ".m", ".mm", ".h", ".c", ".plist", ".strings", ".json", ".xml", ".yaml", ".yml", ".txt", ".md")):
            try:
                text = open(path, "r", encoding="utf-8", errors="ignore").read(2 * 1024 * 1024)
            except OSError:
                continue
            scan_text(text, os.path.relpath(path, root).replace(os.sep, "/"), api_hits, urls, secret_hits, string_hits, class_names)
    return {"files": files, "plists": parsed_plists, "entitlements": file_entitlements, "bytes": total_bytes}


def scan_zip(path, api_hits, urls, secret_hits, string_hits, class_names):
    file_entries = []
    profiles = []
    plists = []
    binaries = []
    frameworks = []
    extensions = []
    managed_assemblies = []
    config_hits = []
    managed_bytes = 0
    privacy = None
    info = None
    info_path = None
    app_prefix = None
    code_signature_files = False
    sizes = {"bytes": 0}
    with zipfile.ZipFile(path) as archive:
        for info_entry in archive.infolist():
            name = info_entry.filename
            file_entries.append({
                "path": name,
                "size": info_entry.file_size,
                "directory": name.endswith("/"),
            })
            sizes["bytes"] += info_entry.file_size
            if len(file_entries) >= MAX_FILE_ENTRIES:
                break
        # Locate the main app bundle.
        for entry in file_entries:
            name = entry["path"]
            if re.match(r"^Payload/[^/]+\.app/Info\.plist$", name) or re.match(r"^[^/]+\.app/Info\.plist$", name):
                info_path = name
                app_prefix = name.rsplit("/Info.plist", 1)[0]
                break
        if info_path:
            info = plist_from_bytes(archive.read(info_path)[:MAX_PLIST_BYTES])
        for entry in file_entries:
            name = entry["path"]
            lower = name.lower()
            if lower.endswith("_codesignature/coderesources"):
                code_signature_files = True
            if lower.endswith("embedded.mobileprovision") or lower.endswith(".mobileprovision"):
                try:
                    profiles.append((name, archive.read(name)[:MAX_PLIST_BYTES]))
                except KeyError:
                    pass
            if lower.endswith("privacyinfo.xcprivacy") or lower.endswith(".xcprivacy"):
                try:
                    plist = plist_from_bytes(archive.read(name)[:MAX_PLIST_BYTES])
                    if plist is not None and privacy is None:
                        privacy = parse_privacy(plist, name)
                    if plist is not None:
                        plists.append({"path": name, "values": plist})
                except KeyError:
                    pass
            if lower.endswith(("info.plist",)) and name != info_path:
                try:
                    plist = plist_from_bytes(archive.read(name)[:MAX_PLIST_BYTES])
                    if plist is not None:
                        plists.append({"path": name, "values": plist})
                except KeyError:
                    pass
            if lower.endswith((".entitlements", ".xcent")):
                try:
                    plist = plist_from_bytes(archive.read(name)[:MAX_PLIST_BYTES])
                    if plist is not None:
                        plists.append({"path": name, "values": plist})
                except KeyError:
                    pass
            if lower.endswith(".strings"):
                try:
                    text = archive.read(name)[:2 * 1024 * 1024].decode("utf-8", "ignore")
                    scan_text(text, name, api_hits, urls, secret_hits, string_hits, class_names)
                except KeyError:
                    pass
        frameworks = parse_frameworks(archive, app_prefix or "Payload/")
        extensions = parse_extensions(archive, app_prefix or "Payload/")
        # Scan app/framework Mach-O files and dylibs.
        binary_names = []
        executable_name = str((info or {}).get("CFBundleExecutable") or os.path.basename(app_prefix or "").replace(".app", "")).lower()
        for entry in file_entries:
            name = entry["path"]
            lower = name.lower()
            if entry["directory"]:
                continue
            if not app_prefix or not name.startswith(app_prefix + "/"):
                continue
            if lower == f"{app_prefix.lower()}/{executable_name}" or lower.endswith(".dylib") or "/frameworks/" in lower:
                binary_names.append(name)
        for name in binary_names[:80]:
            if not name.startswith(app_prefix + "/"):
                continue
            try:
                data = archive.read(name)
            except KeyError:
                continue
            if len(data) > MAX_BINARY_BYTES or not is_macho(data):
                continue
            info_bin = lief_binary_info(name, data)
            info_bin.update({"path": name, "size": len(data)})
            info_bin["name"] = os.path.basename(name)
            binaries.append(info_bin)
            for value in extract_printable_strings(data):
                scan_text(value, name, api_hits, urls, secret_hits, string_hits, class_names)
        # .NET MAUI/Xamarin and Unity often ship managed .dll files beside the
        # Mach-O launcher. They are not Mach-O, but their metadata and string
        # heaps contain secrets, endpoints, and configuration identifiers.
        managed_assemblies, managed_bytes = scan_managed_assemblies(
            archive, app_prefix, api_hits, urls, secret_hits, string_hits, class_names, config_hits
        )
    # Real secrets take priority over configuration values when filling the
    # side-channel cap, but config hits still reach the Vault/report.
    for hit in config_hits:
        if len(secret_hits) >= MAX_SECRET_HITS:
            break
        secret_hits.append(hit)
    return {
        "file_entries": file_entries,
        "app_prefix": app_prefix,
        "info": info,
        "info_path": info_path,
        "profiles_raw": profiles,
        "plists": plists,
        "frameworks": frameworks,
        "extensions": extensions,
        "privacy": privacy,
        "binaries": binaries,
        "managed_assemblies": managed_assemblies,
        "managed_bytes": managed_bytes,
        "config_hits": config_hits,
        "bytes": sizes["bytes"],
        "code_signature_files": code_signature_files,
    }


def summarize(parsed, profile_data, file_entitlements):
    info = parsed.get("info") or {}
    profiles = parse_profiles(parsed.get("profiles_raw") or [])
    merged_entitlements, entitlement_sources = merge_entitlements(profiles, file_entitlements)
    ats = ats_summary(info)
    api_hits = parsed["api_hits"]
    defenses = {
        "jailbreak_detection": bool(api_hits.get("jailbreak_detection")),
        "anti_debug": bool(api_hits.get("anti_debug")),
        "anti_vm": bool(api_hits.get("anti_vm")),
        "anti_tamper": bool(api_hits.get("anti_tamper")),
        "frida_detection": bool(api_hits.get("frida_detection")),
        "certificate_pinning": bool(api_hits.get("certificate_pinning") or api_hits.get("ssl_pinning")),
        "obfuscation": bool(api_hits.get("packers")),
        "packers": sorted(api_hits.get("packers") or []),
        "encrypted": any(item.get("encrypted") for item in parsed.get("binaries") or []),
        "signals": [],
    }
    for key in ("jailbreak_detection", "anti_debug", "anti_vm", "anti_tamper", "frida_detection"):
        if defenses[key]:
            defenses["signals"].append(key)
    if defenses["certificate_pinning"]:
        defenses["signals"].append("certificate_pinning")
    for packer in defenses["packers"]:
        defenses["signals"].append(f"packer:{packer}")
    associated = merged_entitlements.get("com.apple.developer.associated-domains") if isinstance(merged_entitlements, dict) else None
    return {
        "app": info_summary(info),
        "signing": {
            "profiles": profiles,
            "code_signature": bool(parsed.get("code_signature_files")) or any(item.get("code_signature") for item in parsed.get("binaries") or []),
            "encrypted": defenses["encrypted"],
            "profile_count": len(profiles),
        },
        "entitlements": {
            "merged": merged_entitlements,
            "sources": entitlement_sources,
            "associated_domains": associated if isinstance(associated, list) else [],
            "app_groups": merged_entitlements.get("com.apple.security.application-groups") if isinstance(merged_entitlements, dict) else [],
            "keychain_groups": merged_entitlements.get("keychain-access-groups") if isinstance(merged_entitlements, dict) else [],
            "get_task_allow": bool(merged_entitlements.get("get-task-allow")) if isinstance(merged_entitlements, dict) else False,
            "aps_environment": merged_entitlements.get("aps-environment") if isinstance(merged_entitlements, dict) else None,
        },
        "privacy": parsed.get("privacy"),
        "frameworks": parsed.get("frameworks") or [],
        "extensions": parsed.get("extensions") or [],
        "binaries": parsed.get("binaries") or [],
        "managed_assemblies": parsed.get("managed_assemblies") or [],
        "managed_bytes": parsed.get("managed_bytes") or 0,
        "config_hits": [
            {key: value for key, value in hit.items() if key != "value"}
            for hit in (parsed.get("config_hits") or [])
        ],
        "defenses": defenses,
        "api_hits": {
            **{key: value for key, value in api_hits.items() if isinstance(value, bool)},
            "weak_crypto": sorted(api_hits.get("weak_crypto") or []),
            "trackers": sorted(api_hits.get("trackers") or []),
            "packers": sorted(api_hits.get("packers") or []),
            "ip_addresses": sorted(api_hits.get("ip_addresses") or []),
            "private_ips": sorted(api_hits.get("private_ips") or []),
            "urls": api_hits.get("urls") or [],
            "ats": ats,
            "usage_descriptions": (info_summary(info).get("usage_descriptions") or {}),
        },
        "urls": api_hits.get("urls") or [],
        "secret_hits": api_hits.get("secret_hits") or [],
        "file_entries": parsed.get("file_entries") or [],
        "app_prefix": parsed.get("app_prefix"),
    }


def main(argv):
    if len(argv) < 2:
        print(json.dumps({"error": "Usage: ios-analyze.py <ipa|app|source> [secrets-output]"}))
        return 2
    target = os.path.abspath(argv[1])
    secrets_output = argv[2] if len(argv) > 2 else None
    if not os.path.exists(target):
        print(json.dumps({"error": f"File not found: {target}"}))
        return 2
    api_hits = empty_api_hits()
    urls = api_hits["urls"]
    secret_hits = api_hits["secret_hits"]
    string_hits = []
    class_names = []
    errors = []
    try:
        if os.path.isdir(target):
            parsed = source_scan(target, api_hits, urls, secret_hits, string_hits, class_names)
            parsed.update({"format": "source", "profiles_raw": [], "privacy": None, "binaries": [], "frameworks": [], "extensions": [], "app_prefix": None})
            info_candidates = [item for item in parsed.get("plists") or [] if item["path"].lower().endswith("info.plist")]
            if info_candidates:
                chosen = min(info_candidates, key=lambda item: len(item["path"]))
                parsed["info"] = chosen["values"]
                parsed["info_path"] = chosen["path"]
            for item in parsed.get("plists") or []:
                if item["path"].lower().endswith(".xcprivacy"):
                    parsed["privacy"] = parse_privacy(item["values"], item["path"])
                    break
            parsed["api_hits"] = api_hits
            parsed["file_entries"] = [
                {"path": os.path.relpath(path, target).replace(os.sep, "/"), "size": os.path.getsize(path), "directory": False}
                for path in (parsed.get("files") or [])
            ]
            file_entitlements = parsed.get("entitlements") or []
        elif zipfile.is_zipfile(target):
            parsed = scan_zip(target, api_hits, urls, secret_hits, string_hits, class_names)
            parsed["format"] = "ipa" if parsed.get("app_prefix", "").endswith(".app") else "app"
            parsed["api_hits"] = api_hits
            file_entitlements = [item for item in parsed.get("plists") or [] if item["path"].lower().endswith((".entitlements", ".xcent"))]
        else:
            print(json.dumps({"error": "The uploaded file is not an IPA, app bundle, or iOS source directory."}))
            return 2
        summary = summarize(parsed, parsed.get("profiles_raw") or [], file_entitlements)
        result = {
            "schema_version": "1.0",
            "format": parsed.get("format"),
            "source_file": os.path.basename(target),
            "generated_at": now_iso(),
            "errors": errors,
            **summary,
            "file_entries": {
                "count": len(parsed.get("file_entries") or []),
                "truncated": len(parsed.get("file_entries") or []) >= MAX_FILE_ENTRIES,
                "bytes": parsed.get("bytes") or 0,
                "entries": parsed.get("file_entries") or [],
            },
            "coverage": {
                "files_total": len(parsed.get("file_entries") or []),
                "files_scanned": len(parsed.get("file_entries") or []),
                "bytes_scanned": parsed.get("bytes") or 0,
                "plists_parsed": len(parsed.get("plists") or []),
                "binaries_parsed": sum(1 for item in parsed.get("binaries") or [] if not item.get("parse_error")),
                "binaries_failed": sum(1 for item in parsed.get("binaries") or [] if item.get("parse_error")),
                "managed_assemblies": len(parsed.get("managed_assemblies") or []),
                "managed_bytes": parsed.get("managed_bytes") or 0,
                "config_values": len(parsed.get("config_hits") or []),
                "frameworks": len(parsed.get("frameworks") or []),
                "extensions": len(parsed.get("extensions") or []),
                "privacy_manifests": 1 if parsed.get("privacy") else 0,
                "strings_scanned": len(string_hits),
                "class_names": len(class_names),
            },
            "class_names": class_names[:MAX_CLASS_NAMES],
            "string_hits": string_hits[:MAX_EVIDENCE_STRINGS],
            "_evidence": {
                "info_plist": parsed.get("info"),
                "entitlements": summary.get("entitlements"),
                "strings": string_hits,
            },
        }
        evidence = result.pop("_evidence", None)
        for hit in result.get("string_hits") or []:
            hit.pop("value", None)
        # Secret values travel only through the 0600 side channel. The JSON
        # document contains no secret or raw string values.
        result.pop("secret_hits", None)
        if evidence:
            evidence.pop("strings", None)
        try:
            write_evidence(evidence_dir_for(target), evidence, result)
        except Exception as exc:
            errors.append(f"Evidence capture failed: {exc}")
        write_secrets_file(secrets_output, secret_hits)
        # stdout is a machine-readable transport, not a log sink. Secret
        # values and raw string values have already been removed above.
        sys.stdout.write(json.dumps(result, ensure_ascii=False) + "\n")
        sys.stdout.flush()
        return 0
    except Exception as exc:
        print(json.dumps({"error": str(exc)[:1000], "format": "ios", "errors": [str(exc)[:1000]]}))
        return 1


def write_evidence(directory, evidence, result):
    if not evidence:
        return
    os.makedirs(directory, exist_ok=True)
    assessment_lines = []
    app = result.get("app") or {}
    assessment_lines.append("iOS static assessment")
    assessment_lines.append(f"Source: {result.get('source_file')}")
    assessment_lines.append(f"Format: {result.get('format')}")
    assessment_lines.append(f"Bundle: {app.get('bundle_id') or '—'}")
    assessment_lines.append(f"App: {app.get('name') or '—'}")
    assessment_lines.append(f"Version: {app.get('version') or '—'} ({app.get('build') or '—'})")
    assessment_lines.append(f"Minimum OS: {app.get('min_os') or '—'}")
    signing = result.get("signing") or {}
    assessment_lines.append(f"Profiles: {signing.get('profile_count') or 0}; encrypted: {bool(signing.get('encrypted'))}")
    for profile in (signing.get("profiles") or [])[:5]:
        assessment_lines.append(f"Profile: {profile.get('path')} type={profile.get('type')} expires={profile.get('expires')} get-task-allow={profile.get('get_task_allow')}")
    entitlements = result.get("entitlements") or {}
    for key, value in sorted((entitlements.get("merged") or {}).items()):
        assessment_lines.append(f"Entitlement: {key}={read_trimmed(value, 400)}")
    ats = (app.get("ats") or {})
    assessment_lines.append(f"ATS: arbitraryLoads={ats.get('allows_arbitrary_loads')} webContent={ats.get('allows_arbitrary_loads_in_web_content')} localNetworking={ats.get('allows_local_networking')} insecureDomains={','.join(ats.get('insecure_exception_domains') or [])}")
    assessment_lines.append(f"URL schemes: {', '.join(app.get('url_schemes') or []) or 'none'}")
    assessment_lines.append(f"File sharing: {bool(app.get('file_sharing'))}; open-in-place: {bool(app.get('open_documents_in_place'))}")
    privacy = result.get("privacy") or {}
    assessment_lines.append(f"Privacy manifest: {privacy.get('path') or 'not found'}; tracking={bool(privacy.get('tracking'))}")
    for framework in (result.get("frameworks") or [])[:20]:
        assessment_lines.append(f"Framework: {framework.get('name')} ({framework.get('bundle_id') or '—'})")
    for extension in (result.get("extensions") or [])[:20]:
        assessment_lines.append(f"Extension: {extension.get('name')} point={extension.get('extension_point')} principal={extension.get('principal_class')}")
    defenses = result.get("defenses") or {}
    assessment_lines.append(f"Defenses: {', '.join(defenses.get('signals') or []) or 'none detected'}")
    for binary in (result.get("binaries") or [])[:20]:
        assessment_lines.append(f"Binary: {binary.get('path')} arch={','.join(binary.get('architectures') or [])} pie={binary.get('pie')} canary={binary.get('stack_canary')} arc={binary.get('arc')} encrypted={binary.get('encrypted')} error={binary.get('parse_error') or '—'}")
    for error in (result.get("errors") or [])[:10]:
        assessment_lines.append(f"Note: {error}")
    with open(os.path.join(directory, EVIDENCE_FILES["assessment"]), "w", encoding="utf-8") as handle:
        handle.write("\n".join(assessment_lines) + "\n")
    if evidence.get("info_plist") is not None:
        with open(os.path.join(directory, EVIDENCE_FILES["info_plist"]), "w", encoding="utf-8") as handle:
            handle.write(json.dumps(evidence["info_plist"], indent=2, ensure_ascii=False, default=str))
    if evidence.get("entitlements") is not None:
        with open(os.path.join(directory, EVIDENCE_FILES["entitlements"]), "w", encoding="utf-8") as handle:
            handle.write(json.dumps(evidence["entitlements"], indent=2, ensure_ascii=False, default=str))
    if result.get("string_hits"):
        with open(os.path.join(directory, EVIDENCE_FILES["strings"]), "w", encoding="utf-8") as handle:
            for hit in result["string_hits"]:
                # Never persist the raw string value in the evidence file.
                # Source, index, and matched reason are enough to reproduce it.
                handle.write(f'{hit["source"]}\t#{hit["index"]}\t{",".join(hit["reasons"])}\n')


if __name__ == "__main__":
    sys.exit(main(sys.argv))
