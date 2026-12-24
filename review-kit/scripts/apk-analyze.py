#!/usr/bin/env python3
"""Static Android package assessment.

Parses APK/AAB/APKS/XAPK containers without installing or executing them.
Outputs a single JSON document on stdout. Set APK_ANALYZE_DEBUG=1 to keep
library logs on stderr.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

ANDROID_NS = "http://schemas.android.com/apk/res/android"
NS = "{%s}" % ANDROID_NS
BUNDLETOOL_JAR = os.environ.get("BUNDLETOOL_JAR", "/usr/local/bin/bundletool.jar")
JAVA_BIN = os.environ.get("JAVA_BIN", "java")
JADX_BIN = os.environ.get("JADX_BIN", "jadx")
DEOBFUSCATE = os.environ.get("APK_DEOBFUSCATE", "auto").lower()
DEOBFUSCATE_TIMEOUT = int(os.environ.get("APK_DEOBFUSCATE_TIMEOUT", "300"))
MAX_DEX_STRINGS = int(os.environ.get("APK_MAX_DEX_STRINGS", "2000000"))
MAX_SECRET_HITS = int(os.environ.get("APK_MAX_SECRET_HITS", "500"))
MAX_URLS = int(os.environ.get("APK_MAX_URLS", "1000"))
MAX_COMPONENTS = 200
MAX_EVIDENCE_STRINGS = int(os.environ.get("APK_MAX_EVIDENCE_STRINGS", "500"))
EVIDENCE_FILES = {
    "manifest": "manifest.xml",
    "dex": "dex-strings.txt",
    "native": "native-strings.txt",
    "certificates": "certificates.txt",
}

NATIVE_SCAN_LIBS = ("libapp.so",)
MAX_NATIVE_BYTES = 32 * 1024 * 1024
NATIVE_SIGNAL_NEEDLES = {
    "root_detection": ("rootbeer", "isrooted", "checkroot", "magisk", "/system/bin/su", "test-keys"),
    "frida_detection": ("frida", "gum-js-loop", "linjector", "27042"),
    "emulator_detection": ("goldfish", "ranchu", "genymotion", "bluestacks", "ro.kernel.qemu"),
    "debugger_detection": ("isdebuggerconnected", "tracerpid", "ptrace"),
    "integrity_check": ("safetynet", "play integrity", "attestation", "firebaseappcheck"),
    "pairip": ("pairip", "libpairip", "pairipcore"),
    "tamper_check": ("get_signatures", "checksignature", "verifysignature", "signatures"),
    "hardcoded_secret": ("api_key", "apikey", "secret_key", "private_key", "bearer "),
    "jwt": ("alg:none", "jsonwebtoken", "dart_jsonwebtoken", "jwt"),
    "webview_bridge": ("addjavascriptinterface", "javascriptchannel", "postmessage", "shouldoverrideurlloading"),
    "ssl_pinning": ("certificatepinner", "sslpinning", "pinning", "x509trustmanager"),
    "biometric": ("biometricprompt", "bioauth", "localauthentication", "fingerprint"),
    "passkey": ("passkey", "webauthn", "publickeycredential", "credentialmanager"),
    "clipboard": ("clipboardmanager", "setprimaryclip", "getprimaryclip"),
    "accessibility": ("accessibilityservice", "accessibilitynodeinfo"),
    "notification_listener": ("notificationlistenerservice",),
    "vpn": ("vpnservice",),
    "ime": ("inputmethodservice", "keyboard"),
    "device_admin": ("deviceadminreceiver", "devicepolicymanager"),
    "media_projection": ("mediaprojection", "mediaprojectionmanager"),
}

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("Stripe live key", re.compile(r"sk_live_[0-9A-Za-z]{20,}")),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}")),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("Embedded flag", re.compile(r"\b(?:FLAG|CTF|HTB|THM|PICOCTF)\{[A-Za-z0-9_@!#$%^&*()\-+=:;,.?/]{4,200}\}", re.IGNORECASE)),
]

def valid_private_key_block(text):
    """Return true only for a PEM block that contains real base64 key material.

    DEX string tables contain individual marker constants such as
    ``-----BEGIN PRIVATE KEY-----`` next to a PEM parser's regex. A raw-bytes
    search can pair that marker with the next ``END`` marker and invent a key.
    Require at least two base64-like body lines before reporting a private key.
    """
    value = str(text or "")
    begin = re.search(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", value)
    end = re.search(r"-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", value)
    if not begin or not end or end.start() <= begin.end():
        return False
    body = value[begin.end():end.start()]
    lines = [line.strip() for line in body.splitlines() if line.strip()]
    base64_lines = [line for line in lines if re.fullmatch(r"[A-Za-z0-9+/=]{16,}", line)]
    return len(base64_lines) >= 2 and sum(len(line) for line in base64_lines) >= 64


URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)
CONTENT_URI_RE = re.compile(r"content://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
WEAK_CRYPTO = ("/MD5", "SHA-1", "SHA1", "DES/", "AES/ECB", "ECB/")
WEBVIEW_DEBUG = ("setWebContentsDebuggingEnabled",)
JS_INTERFACE = ("addJavascriptInterface",)
TRUST_ALL = ("ALLOW_ALL_HOSTNAME_VERIFIER", "TrustAllCerts", "X509TrustManager")
ASSET_TEXT_EXTENSIONS = {
    ".json", ".xml", ".txt", ".properties", ".js", ".html", ".htm",
    ".yaml", ".yml", ".env", ".pem", ".key", ".cfg", ".ini", ".csv", ".conf",
}

# Strong class-prefix markers for cross-platform runtimes. File and native
# library markers are preferred, but these catch split packages where the
# assets or a library may live in another split.
CLASS_MARKERS = {
    "Lio/flutter/": "flutter",
    "Lcom/facebook/react/": "react_native",
    "Lorg/apache/cordova/": "cordova",
    "Lcom/getcapacitor/": "capacitor",
    "Lmono/": "xamarin",
    "Lcom/unity3d/player/": "unity",
    "Lcom/tns/": "nativescript",
    "Landroidx/compose/": "compose",
    "Lkotlin/": "kotlin",
    "Landroidx/browser/trusted/": "twa",
    "Landroidx/browser/customtabs/": "custom_tabs",
}

API_NEEDLES = {
    "webview_debugging": ("setWebContentsDebuggingEnabled",),
    "javascript_interface": ("addJavascriptInterface",),
    "binder_service": ("onBind", "IBinder", "Stub", "AIDL"),
    "binder_caller_check": ("getCallingUid", "getCallingPackage", "enforceCallingPermission", "checkCallingPermission"),
    "dynamic_code_loading": ("DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader", "loadDex"),
    "license_check": ("isProUnlocked", "isPremium", "LicenseManager", "BillingClient", "purchase", "entitlement"),
    "weak_tls_protocol": ("TLSv1", "TLSv1.1", "SSLv3", "PROTOCOL_TLSv1", "setEnabledProtocols"),
    "mixed_content": ("MIXED_CONTENT_ALWAYS_ALLOW", "setMixedContentMode"),
    "keystore_use": ("AndroidKeyStore", "KeyGenParameterSpec", "KeyStore.getInstance"),
    "predictable_key_material": ("Build.MANUFACTURER", "Build.MODEL", "Build.DEVICE", "Build.PRODUCT", "Landroid/os/Build;"),
    "trust_all_certificates": ("ALLOW_ALL_HOSTNAME_VERIFIER", "TrustAllCerts", "X509TrustManager"),
    "insecure_random": ("Ljava/util/Random;", "java/util/Random", "Math.random", "Lkotlin/random/Random;"),
    "logging": ("Landroid/util/Log;", "android/util/Log", "Log.d", "Log.e", "Log.i", "Log.w"),
    "raw_sql": ("execSQL", "compileStatement", "rawQuery"),
    "world_readable_storage": (
        "MODE_WORLD_READABLE",
        "MODE_WORLD_WRITABLE",
        "Context.MODE_WORLD_READABLE",
        "Context.MODE_WORLD_WRITABLE",
    ),
    "external_storage": ("getExternalStorageDirectory", "getExternalFilesDir", "getExternalCacheDir", "WRITE_EXTERNAL_STORAGE", "READ_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE"),
    "temp_file": ("createTempFile", "getCacheDir", "getExternalCacheDir"),
    "clipboard": ("ClipboardManager", "setPrimaryClip", "getPrimaryClip"),
    "webview_javascript": ("setJavaScriptEnabled", "setAllowFileAccess", "setAllowUniversalAccessFromFileURLs", "evaluateJavascript"),
    "certificate_pinning": ("CertificatePinner", "TrustKit", "pin-set", "sha256/", "ssl_pinning"),
    "command_exec": ("/system/bin/cat", "Runtime.exec", "ProcessBuilder", "Runtime.getRuntime", "su -c", "/system/bin/sh"),
    "cat_command": ("/system/bin/cat",),
    "device_identifiers": ("getDeviceId", "getImei", "getMeid", "getSubscriberId"),
    "sms_send": ("SmsManager", "sendTextMessage", "sendMultipartTextMessage"),
    "contacts_read": ("ContactsContract", "content://com.android.contacts", "ContactsContract$Contacts"),
    "local_file_read": ("openFileInput", "FileInputStream", "readLine", "readTextFile"),
    "root_detection": ("RootBeer", "isRooted", "checkRoot", "RootTools", "Superuser", "magisk", "busybox", "/system/xbin/su", "/system/bin/su", "test-keys"),
    "emulator_detection": ("isEmulator", "ro.kernel.qemu", "goldfish", "ranchu", "genymotion", "bluestacks", "vbox86", "Build.FINGERPRINT", "Build.MODEL", "Build.MANUFACTURER", "Build.HARDWARE", "Build.PRODUCT"),
    "integrity_check": ("SafetyNet", "Play Integrity", "IntegrityManager", "FirebaseAppCheck", "Attestation"),
    "debugger_check": ("isDebuggerConnected", "Debug.isDebuggerConnected", "TracerPid", "ptrace"),
    "play_integrity": ("IntegrityManager", "requestIntegrityToken", "StandardIntegrityManager", "Play Integrity"),
    "play_installer": ("getInstallerPackageName", "getInstallSourceInfo", "getInstallingPackageName", "com.android.vending"),
    "play_licensing": ("LicenseChecker", "com/google/android/vending/licensing", "LicenseValidator", "com.android.vending.licensing"),
    "play_signature": ("GET_SIGNING_CERTIFICATES", "SigningInfo", "getApkContentsSigners", "checkSignatures"),
    "tamper_check": ("GET_SIGNATURES", "checkSignature", "verifySignature", "PackageInfo", "signatures"),
}

TRACKER_PREFIXES = {
    "Firebase": ("com/google/firebase", "com/google/android/gms"),
    "Pendo": ("sdk/pendo", "io/pendo"),
    "Datadog": ("com/datadog",),
    "Flutter": ("io/flutter",),
    "Facebook": ("com/facebook",),
    "Amplitude": ("com/amplitude",),
    "Mixpanel": ("com/mixpanel",),
    "Segment": ("com/segment",),
    "Braze": ("com/braze", "com/appboy"),
    "OneSignal": ("com/onesignal",),
    "Adjust": ("com/adjust",),
    "AppsFlyer": ("com/appsflyer",),
    "Sentry": ("io/sentry",),
    "New Relic": ("com/newrelic",),
    "Bugsnag": ("com/bugsnag",),
    "Crashlytics": ("com/google/firebase/crashlytics", "com/crashlytics"),
    "Google Ads": ("com/google/android/gms/ads",),
}

# APKiD-style application-defense fingerprints. These are reported as an
# inventory of what the app does to resist analysis, not as vulnerabilities.
DEFENSE_PATTERNS = {
    "packer:DexGuard": ("dexguard", "com/guard", "ldexguard"),
    "packer:Bangcle": ("bangcle", "libsecexe", "secneo", "com/secneo"),
    "packer:Qihoo": ("qihoo", "libjiagu", "libprotectclass"),
    "packer:Tencent": ("tencent", "libshell", "stubapp", "libtosprotection"),
    "packer:Alibaba": ("alibaba", "libmobisec", "mobisec"),
    # Require distinctive Ijiami markers; bare "ijm" / generic libexec.so false-positive.
    "packer:Ijiami": ("ijiami", "libijmprotect", "libexecmain.so", "ijmProtection"),
    "packer:Legu": ("legu", "libshella", "libshellx"),
    "packer:Baidu": ("baiduprotect", "libbaiduprotect"),
    "packer:APKProtect": ("apkprotect",),
    "packer:UPX": ("upx!", "upx0", "upx1"),
    "compiler:R8": ("com/android/tools/r8", "lcom/android/tools/r8"),
    "compiler:D8": ("com/android/tools/d8", "lcom/android/tools/d8"),
    "compiler:Kotlin": ("kotlin/jvm", "lkotlin/"),
    "compiler:Flutter": ("io/flutter", "libflutter"),
    "compiler:ReactNative": ("com/facebook/react", "libreactnative"),
    "compiler:Unity": ("com/unity3d", "libunity"),
    "obfuscator:ProGuard": ("proguard", "mapping.txt"),
    "integrity:PairIP": ("pairip", "com/pairip", "com.pairip", "libpairip", "licensecheck"),
    "integrity:PlayIntegrity": ("play/core/integrity", "integritymanager", "standardintegrity"),
    "distribution:PlayInstaller": ("getinstallerpackagename", "getinstallsourceinfo", "com.android.vending"),
    "distribution:PlayLicensing": ("com/google/android/vending/licensing", "licensechecker"),
    "distribution:PlaySignature": ("getsigningcertificates", "getapkcontentssigners", "checksignatures"),
}

IGNORED_URL_HOSTS = {
    "schemas.android.com", "www.w3.org", "ns.adobe.com", "xmlpull.org",
    "www.xmlpull.org", "json-schema.org", "schemas.xmlsoap.org", "www.apache.org",
}

IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
IP_PORT_RE = re.compile(r"\b((?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)):\d{2,5}\b")
PRIVATE_IP_RE = re.compile(r"^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)")


def is_application_url(parsed):
    host = (parsed.hostname or "").lower()
    if not host or host in IGNORED_URL_HOSTS:
        return False
    path_value = (parsed.path or "").lower()
    return not (path_value.endswith(".dtd") or path_value.endswith(".xsd"))


PII_NEEDLES = ("email", "phone", "ssn", "date_of_birth", "dob", "location", "contacts", "token", "address")


def collect_ip_addresses(text, api_hits):
    sensitive_query = re.compile(r"(?:[?&])(?:token|access_token|api_key|password|email|phone|ssn)=", re.I)
    if sensitive_query.search(text):
        api_hits["token_in_url"] = True
    for raw in URL_RE.findall(text):
        try:
            parsed = urlsplit(raw)
            host = (parsed.hostname or "").strip()
        except ValueError:
            continue
        if host and IP_RE.fullmatch(host):
            api_hits["ip_addresses"].add(host)
        if sensitive_query.search(raw):
            api_hits["token_in_url"] = True
            if host:
                api_hits["token_in_url_hosts"].add(host.lower())
        if re.search(r"(?:^|\.)(?:staging|dev|test|qa|internal|localhost|10\.0\.2\.2)(?:\.|$)", host, re.I):
            api_hits["staging_endpoint"] = True
    for match in IP_PORT_RE.finditer(text):
        api_hits["ip_addresses"].add(match.group(1))
    for match in IP_RE.finditer(text):
        value = match.group(0)
        if PRIVATE_IP_RE.match(value):
            api_hits["ip_addresses"].add(value)


def empty_api_hits():
    return {
        "webview_debugging": False,
        "javascript_interface": False,
        "binder_service": False,
        "binder_caller_check": False,
        "dynamic_code_loading": False,
        "license_check": False,
        "weak_tls_protocol": False,
        "mixed_content": False,
        "keystore_use": False,
        "predictable_key_material": False,
        "token_in_url": False,
        "token_in_url_hosts": set(),
        "staging_endpoint": False,
        "trust_all_certificates": False,
        "insecure_random": False,
        "logging": False,
        "raw_sql": False,
        "world_readable_storage": False,
        "external_storage": False,
        "temp_file": False,
        "clipboard": False,
        "webview_javascript": False,
        "certificate_pinning": False,
        "command_exec": False,
        "cat_command": False,
        "device_identifiers": False,
        "sms_send": False,
        "contacts_read": False,
        "local_file_read": False,
        "root_detection": False,
        "emulator_detection": False,
        "integrity_check": False,
        "debugger_check": False,
        "tamper_check": False,
        "weak_crypto": set(),
        "trackers": set(),
        "ip_addresses": set(),
        "content_uris": set(),
        "class_markers": set(),
        "pii_strings": set(),
        "defenses": set(),
    }


def iso(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat()
    return str(value)


def bool_attr(value, default=False):
    if value is None:
        return default
    return str(value).strip().lower() == "true"


def clean_name(package, name):
    value = str(name or "").strip()
    if not value:
        return ""
    if value.startswith("."):
        return f"{package}{value}"
    if "." not in value:
        return f"{package}.{value}"
    return value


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
    """Write raw secrets to a 0600 side channel instead of stdout.

    The server reads this file for Vault capture and deletes it. Only redacted
    values are printed or written to the human-readable evidence files.
    """
    if not path:
        return
    payload = []
    for hit in secret_hits or []:
        payload.append({
            "type": hit.get("type"),
            "source": hit.get("source"),
            "value": hit.get("value"),
            "redacted": hit.get("redacted"),
        })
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
        raise


def evidence_dir_for(path):
    configured = os.environ.get("APK_EVIDENCE_DIR")
    if configured:
        return os.path.abspath(configured)
    return os.path.join(os.path.dirname(os.path.abspath(path)), ".review-evidence")


def string_reasons(value):
    reasons = []
    for key, needles in API_NEEDLES.items():
        matched = next((needle for needle in needles if needle in value), None)
        if matched:
            reasons.append(f"api:{key}={matched}")
    for name, needles in TRACKER_PREFIXES.items():
        matched = next((needle for needle in needles if needle in value), None)
        if matched:
            reasons.append(f"tracker:{name}={matched}")
    for needle in WEAK_CRYPTO:
        if needle in value:
            reasons.append(f"weak_crypto:{needle.strip('/')}")
    for kind, pattern in SECRET_PATTERNS:
        if pattern.search(value):
            reasons.append(f"secret:{kind}")
    if URL_RE.search(value):
        reasons.append("url")
    if CONTENT_URI_RE.search(value):
        reasons.append("content_uri")
    if IP_RE.search(value):
        reasons.append("ip_address")
    return reasons


def record_string_hit(string_hits, source, index, value, reasons):
    if not reasons or len(string_hits) >= MAX_EVIDENCE_STRINGS:
        return
    text = value
    for kind, pattern in SECRET_PATTERNS:
        match = pattern.search(text)
        if match:
            text = text.replace(match.group(0), redact(match.group(0), kind))
    string_hits.append({
        "source": source,
        "index": index,
        "reasons": reasons[:6],
        "value": text[:400],
    })


def write_evidence(directory, evidence):
    if not evidence:
        return
    os.makedirs(directory, exist_ok=True)
    manifest_xml = evidence.get("manifest_xml")
    if manifest_xml:
        with open(os.path.join(directory, EVIDENCE_FILES["manifest"]), "w", encoding="utf-8") as handle:
            handle.write(manifest_xml if manifest_xml.endswith("\n") else f"{manifest_xml}\n")
    string_hits = evidence.get("string_hits") or []
    if string_hits:
        with open(os.path.join(directory, EVIDENCE_FILES["dex"]), "w", encoding="utf-8") as handle:
            for hit in string_hits:
                # hit["value"] already has secret-pattern values redacted by
                # record_string_hit. Keep the readable URL/host/IP/API value so
                # findings can cite real evidence and source relocation can
                # match it; only hide secret values.
                handle.write(f'{hit["source"]}\t#{hit["index"]}\t{",".join(hit["reasons"])}\t{str(hit["value"])[:400]}\n')
    native_hits = evidence.get("native_hits") or []
    if native_hits:
        with open(os.path.join(directory, EVIDENCE_FILES["native"]), "w", encoding="utf-8") as handle:
            for hit in native_hits:
                handle.write(f'{hit["source"]}\t#{hit["index"]}\t{",".join(hit["reasons"])}\t{str(hit["value"])[:400]}\n')
    mapping_text = evidence.get("mapping_text")
    if mapping_text:
        with open(os.path.join(directory, "deobfuscation-map.txt"), "w", encoding="utf-8") as handle:
            handle.write(mapping_text[:2_000_000])
    certificates = evidence.get("certificates") or []
    if certificates:
        with open(os.path.join(directory, EVIDENCE_FILES["certificates"]), "w", encoding="utf-8") as handle:
            for index, cert in enumerate(certificates, start=1):
                handle.write(f"Certificate {index}\n")
                handle.write(f"  Subject: {cert.get('subject') or '—'}\n")
                handle.write(f"  Issuer: {cert.get('issuer') or '—'}\n")
                handle.write(f"  Valid from: {cert.get('valid_from') or '—'}\n")
                handle.write(f"  Valid to: {cert.get('valid_to') or '—'}\n")
                handle.write(f"  Signature algorithm: {cert.get('hash_algorithm') or '—'}\n")
                handle.write(f"  SHA-1: {cert.get('sha1') or '—'}\n")
                handle.write(f"  SHA-256: {cert.get('sha256') or '—'}\n")


def class_name_descriptors(strings):
    return [
        value for value in strings
        if isinstance(value, str) and value.startswith("L") and value.endswith(";") and "/" in value
    ]


def obfuscation_stats(class_names):
    if not class_names:
        return {"detected": False, "short_class_ratio": 0.0, "class_count": 0}
    short = 0
    for descriptor in class_names:
        body = descriptor[1:-1]
        parts = [part for part in body.split("/") if part]
        if any(len(part) <= 2 for part in parts):
            short += 1
    ratio = short / len(class_names)
    return {
        "detected": ratio >= 0.35,
        "short_class_ratio": round(ratio, 3),
        "class_count": len(class_names),
    }


def summarize_defenses(api_hits, obfuscation, native_signals=None):
    signals = sorted(api_hits.get("defenses", set()))
    native = set(native_signals or [])
    return {
        "anti_debug": bool(api_hits.get("debugger_check")) or "debugger_detection" in native or "frida_detection" in native,
        "anti_vm": bool(api_hits.get("emulator_detection")) or "emulator_detection" in native,
        "root_detection": bool(api_hits.get("root_detection")) or "root_detection" in native,
        "certificate_pinning": bool(api_hits.get("certificate_pinning")) or "ssl_pinning" in native,
        "pairip": bool(api_hits.get("pairip")) or "pairip" in native or any("pairip" in item.lower() for item in signals),
        "play_integrity": bool(api_hits.get("play_integrity")) or "integrity:PlayIntegrity" in signals,
        "play_installer": bool(api_hits.get("play_installer")) or "distribution:PlayInstaller" in signals,
        "play_licensing": bool(api_hits.get("play_licensing")) or "distribution:PlayLicensing" in signals,
        "play_signature": bool(api_hits.get("play_signature")) or "distribution:PlaySignature" in signals,
        "obfuscator": "R8/ProGuard" if (obfuscation or {}).get("detected") else None,
        "packers": [item.split(":", 1)[1] for item in signals if item.startswith("packer:")],
        "compilers": [item.split(":", 1)[1] for item in signals if item.startswith("compiler:")],
        "obfuscators": [item.split(":", 1)[1] for item in signals if item.startswith("obfuscator:")],
        "native": sorted(native),
        "signals": signals + [f"native:{item}" for item in sorted(native)],
    }


def find_mapping_file(files):
    for name in files:
        if re.search(r"(^|/)(mapping\.txt|proguard\.map)$", name, re.IGNORECASE):
            return name
    return None


def read_mapping(apk, name):
    try:
        text = apk.get_file(name).decode("utf-8", "ignore")
    except Exception:
        return "", 0
    entries = sum(1 for line in text.splitlines() if line and not line.startswith("#") and "->" in line)
    return text, entries


def decompile_with_jadx(apk_path):
    if os.environ.get("APK_SKIP_DECOMPILE", "").lower() in ("1", "true", "yes"):
        return {"decompiled": False, "files": 0, "error": None}
    if DEOBFUSCATE == "false":
        return {"decompiled": False, "files": 0, "error": "Decompilation disabled."}
    if not shutil.which(JADX_BIN):
        return {"decompiled": False, "files": 0, "error": "jadx is not installed in this environment."}
    output_dir = os.environ.get("APK_DECOMPILED_DIR") or os.path.join(os.path.dirname(os.path.abspath(apk_path)), "_decompiled")
    try:
        os.makedirs(output_dir, exist_ok=True)
        env = {
            **os.environ,
            "HOME": "/tmp",
            "XDG_CONFIG_HOME": "/tmp/jadx-config",
            "JADX_CONFIG_DIR": "/tmp/jadx-config",
            "TMPDIR": "/tmp",
        }
        result = subprocess.run(
            [JADX_BIN, "-d", output_dir, "--no-res", "--no-imports", "--deobf", "--threads-count", "2", apk_path],
            capture_output=True,
            text=True,
            timeout=DEOBFUSCATE_TIMEOUT,
            env=env,
        )
        count = 0
        for _, _, names in os.walk(output_dir):
            count += len(names)
        if result.returncode != 0 and count == 0:
            return {"decompiled": False, "files": 0, "error": (result.stderr or result.stdout or "jadx failed").strip()[:500]}
        return {"decompiled": count > 0, "files": count, "error": None, "path": output_dir}
    except Exception as exc:
        return {"decompiled": False, "files": 0, "error": str(exc)[:500]}


def manifest_xml_text(manifest):
    import xml.etree.ElementTree as ET
    try:
        ET.register_namespace("android", ANDROID_NS)
    except Exception:
        pass
    try:
        ET.indent(manifest, space="  ")
    except AttributeError:
        pass
    return ET.tostring(manifest, encoding="unicode")


def collect_intent_filters(element, package):
    filters = []
    for node in element.findall("intent-filter"):
        actions = [clean_name(package, item.get(NS + "name")) for item in node.findall("action") if item.get(NS + "name")]
        categories = [clean_name(package, item.get(NS + "name")) for item in node.findall("category") if item.get(NS + "name")]
        data = []
        raw_data = []
        for item in node.findall("data"):
            entry = {}
            for key in ("scheme", "host", "port", "path", "pathPrefix", "pathPattern", "mimeType"):
                value = item.get(NS + key)
                if value:
                    entry[key] = value
            if entry:
                raw_data.append(entry)
        explicit_data = [item for item in raw_data if item.get("scheme") and item.get("host")]
        if explicit_data:
            data.extend(explicit_data)
        schemes = list(dict.fromkeys(item.get("scheme") for item in raw_data if item.get("scheme")))
        hosts = list(dict.fromkeys(item.get("host") for item in raw_data if item.get("host")))
        path_attrs = {}
        for item in raw_data:
            for key in ("port", "path", "pathPrefix", "pathPattern", "mimeType"):
                if item.get(key) and key not in path_attrs:
                    path_attrs[key] = item[key]
        if schemes:
            for scheme in schemes:
                if any(item.get("scheme") == scheme for item in data):
                    continue
                if hosts:
                    for host in hosts:
                        data.append({"scheme": scheme, "host": host, **path_attrs})
                else:
                    data.append({"scheme": scheme, **path_attrs})
        elif hosts:
            for host in hosts:
                if any(item.get("host") == host for item in data):
                    continue
                data.append({"host": host, **path_attrs})
        if not data:
            data = raw_data
        if actions or categories or data:
            filters.append({
                "actions": actions[:20],
                "categories": categories[:20],
                "data": data[:20],
                "deep_link": any(item.get("scheme") and item.get("host") for item in data),
            })
    return filters


def collect_components(application, package, target_sdk):
    components = {"activities": [], "services": [], "receivers": [], "providers": []}
    if application is None:
        return components
    for kind, tag in (("activities", "activity"), ("services", "service"), ("receivers", "receiver"), ("providers", "provider")):
        for element in application.findall(tag):
            if len(components[kind]) >= MAX_COMPONENTS:
                break
            name = clean_name(package, element.get(NS + "name"))
            if not name:
                continue
            filters = collect_intent_filters(element, package)
            exported_attr = element.get(NS + "exported")
            if exported_attr is not None:
                exported = bool_attr(exported_attr)
            elif kind in ("activities", "services", "receivers"):
                exported = bool(filters)
            else:
                exported = target_sdk is not None and int(target_sdk) <= 16
            providers = {
                "authorities": [item.strip() for item in str(element.get(NS + "authorities") or "").split(";") if item.strip()],
                "grant_uri_permissions": bool_attr(element.get(NS + "grantUriPermissions"), False),
                "read_permission": element.get(NS + "readPermission"),
                "write_permission": element.get(NS + "writePermission"),
            }
            entry = {
                "name": name,
                "exported": exported,
                "exported_explicit": exported_attr is not None,
                "permission": element.get(NS + "permission"),
                "enabled": not (element.get(NS + "enabled") is not None and not bool_attr(element.get(NS + "enabled"), True)),
                "launch_mode": element.get(NS + "launchMode"),
                "task_affinity": element.get(NS + "taskAffinity"),
                "allow_task_reparenting": bool_attr(element.get(NS + "allowTaskReparenting"), False),
                "intent_filters": filters,
            }
            if kind == "providers":
                entry.update(providers)
            components[kind].append(entry)
    return components


def collect_manifest(manifest, package, target_sdk):
    application = manifest.find("application")
    app_attrs = application.attrib if application is not None else {}
    uses_sdk = manifest.find("uses-sdk")
    if target_sdk is None and uses_sdk is not None:
        target_sdk = uses_sdk.get(NS + "targetSdkVersion")
    min_sdk = uses_sdk.get(NS + "minSdkVersion") if uses_sdk is not None else None
    if target_sdk is None:
        target_sdk = min_sdk
    try:
        target_sdk_int = int(target_sdk) if target_sdk is not None else None
    except (TypeError, ValueError):
        target_sdk_int = None
    allow_backup = bool_attr(app_attrs.get(NS + "allowBackup"), True)
    cleartext_attr = app_attrs.get(NS + "usesCleartextTraffic")
    uses_cleartext = bool_attr(cleartext_attr, (target_sdk_int is None or target_sdk_int < 28))
    permissions = []
    for element in manifest.findall("permission"):
        name = element.get(NS + "name")
        if name:
            permissions.append({
                "name": name,
                "protection_level": element.get(NS + "protectionLevel") or "normal",
                "declared": True,
            })
    requested = []
    for element in manifest.findall("uses-permission") + manifest.findall("uses-permission-sdk-23"):
        name = element.get(NS + "name")
        if name:
            requested.append({"name": name, "declared": False})
    features = []
    for element in manifest.findall("uses-feature"):
        name = element.get(NS + "name")
        if name:
            features.append({"name": name, "required": bool_attr(element.get(NS + "required"), True)})
    return {
        "package": package,
        "app_name": app_attrs.get(NS + "label"),
        "version_name": manifest.get(NS + "versionName"),
        "version_code": manifest.get(NS + "versionCode"),
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "compile_sdk": manifest.get(NS + "compileSdkVersion"),
        "shared_user_id": manifest.get(NS + "sharedUserId"),
        "permissions": permissions + requested,
        "features": features[:60],
        "components": collect_components(application, package, target_sdk_int),
        "flags": {
            "debuggable": bool_attr(app_attrs.get(NS + "debuggable"), False),
            "allow_backup": allow_backup,
            "allow_backup_explicit": app_attrs.get(NS + "allowBackup") is not None,
            "uses_cleartext_traffic": uses_cleartext,
            "uses_cleartext_traffic_explicit": cleartext_attr is not None,
            "network_security_config": app_attrs.get(NS + "networkSecurityConfig"),
            "request_legacy_external_storage": bool_attr(app_attrs.get(NS + "requestLegacyExternalStorage"), False),
            "test_only": bool_attr(app_attrs.get(NS + "testOnly"), False),
            "full_backup_content": app_attrs.get(NS + "fullBackupContent"),
            "data_extraction_rules": app_attrs.get(NS + "dataExtractionRules"),
        },
    }


def collect_signing(apk):
    certificates = []
    try:
        signers = apk.get_certificates()
    except Exception:
        signers = []
    for cert in signers[:5]:
        subject = getattr(cert, "subject", None)
        issuer = getattr(cert, "issuer", None)
        native = subject.native if hasattr(subject, "native") else {}
        certificates.append({
            "subject": getattr(subject, "human_friendly", None) or "—",
            "subject_common_name": native.get("common_name") if isinstance(native, dict) else None,
            "issuer": getattr(issuer, "human_friendly", None) or "—",
            "valid_from": iso(getattr(cert, "not_valid_before", None)),
            "valid_to": iso(getattr(cert, "not_valid_after", None)),
            "sha1": getattr(cert, "sha1", b"").hex() if getattr(cert, "sha1", None) else None,
            "sha256": getattr(cert, "sha256", b"").hex() if getattr(cert, "sha256", None) else None,
            "hash_algorithm": getattr(cert, "hash_algo", None),
        })
    return {
        "v1": bool(apk.is_signed_v1()) if hasattr(apk, "is_signed_v1") else None,
        "v2": bool(apk.is_signed_v2()) if hasattr(apk, "is_signed_v2") else None,
        "v3": bool(apk.is_signed_v3()) if hasattr(apk, "is_signed_v3") else None,
        "certificates": certificates,
        "debug_certificate": any(
            (cert.get("subject_common_name") or "").lower() == "android debug"
            or "android debug" in (cert.get("subject") or "").lower()
            for cert in certificates
        ),
    }


def collect_defense_paths(paths, api_hits):
    """Detect packers/instrumentation from file and library names.

    APKiD inspects DEX structure; this analyzer is string-based, so container
    paths and native library names are an additional signal (for example
    ``libjiagu.so`` or ``libdexguard.so``).
    """
    joined = "\n".join(str(item).lower() for item in paths if item)
    if not joined:
        return
    for key, needles in DEFENSE_PATTERNS.items():
        if any(needle in joined for needle in needles):
            api_hits["defenses"].add(key)


def scan_text_blob(text, source, secret_hits, urls, api_hits, string_hits=None):
    if not isinstance(text, str) or not text:
        return
    if len(secret_hits) < MAX_SECRET_HITS:
        for kind, pattern in SECRET_PATTERNS:
            match = pattern.search(text)
            if match:
                if kind == "Private key" and not valid_private_key_block(match.group(0)):
                    continue
                if not any(item["type"] == kind and item["source"] == source for item in secret_hits):
                    hit = {
                        "type": kind,
                        "redacted": redact(match.group(0), kind),
                        "value": match.group(0)[:2000],
                        "source": source,
                    }
                    asset_source = source.startswith(("assets/", "res/raw/")) or "/assets/" in source
                    if asset_source:
                        hit["path"] = source
                        hit["line"] = text[:match.start()].count("\n") + 1
                        hit["asset"] = True
                    secret_hits.append(hit)
                break
    if len(urls) < MAX_URLS:
        for raw in URL_RE.findall(text):
            try:
                parsed = urlsplit(raw)
            except ValueError:
                continue
            if not is_application_url(parsed):
                continue
            host = (parsed.hostname or "").lower()
            entry = {"scheme": parsed.scheme.lower(), "host": host, "path": (parsed.path or "")[:120]}
            key = (entry["scheme"], entry["host"], entry["path"])
            if not any((item["scheme"], item["host"], item["path"]) == key for item in urls):
                urls.append(entry)
            if len(urls) >= MAX_URLS:
                break
    for key, needles in API_NEEDLES.items():
        if any(needle in text for needle in needles):
            api_hits[key] = True
    for name, needles in TRACKER_PREFIXES.items():
        if any(needle in text for needle in needles):
            api_hits["trackers"].add(name)
    lowered_text = text.lower()
    for key, needles in DEFENSE_PATTERNS.items():
        if any(needle in lowered_text for needle in needles):
            api_hits["defenses"].add(key)
    collect_ip_addresses(text, api_hits)
    for uri in CONTENT_URI_RE.findall(text):
        api_hits["content_uris"].add(uri[:300])
    for needle in WEAK_CRYPTO:
        if needle in text:
            api_hits["weak_crypto"].add(needle.strip("/"))
    lowered_text = text.lower()
    for needle in PII_NEEDLES:
        if needle in lowered_text:
            api_hits["pii_strings"].add(needle)
    if string_hits is not None:
        for line_number, line in enumerate(text.splitlines(), start=1):
            if len(string_hits) >= MAX_EVIDENCE_STRINGS:
                break
            reasons = string_reasons(line)
            if reasons:
                record_string_hit(string_hits, source, line_number, line.strip(), reasons)


def scan_native_bytes(data, source, native_signals, native_hits):
    if not data:
        return 0
    scanned = 0
    for match in re.finditer(rb"[\x20-\x7e]{6,300}", data):
        value = match.group(0).decode("utf-8", "ignore").strip()
        if not value:
            continue
        scanned += 1
        lower = value.lower()
        for signal, needles in NATIVE_SIGNAL_NEEDLES.items():
            if signal in native_signals:
                continue
            if any(needle in lower for needle in needles):
                native_signals.add(signal)
                record_string_hit(native_hits, source, scanned, value, [f"native_{signal}"])
    return scanned


def scan_dex_bytes(data, source, strings_seen, secret_hits, urls, api_hits, string_hits=None, class_names=None):
    from androguard.core.dex import DEX
    dex = DEX(data)
    strings = dex.get_strings()
    for index, value in enumerate(strings):
        if not isinstance(value, str) or len(value) < 4:
            continue
        if MAX_DEX_STRINGS > 0 and strings_seen[0] >= MAX_DEX_STRINGS:
            break
        strings_seen[0] += 1
        if len(secret_hits) < MAX_SECRET_HITS:
            for kind, pattern in SECRET_PATTERNS:
                match = pattern.search(value)
                if match:
                    if kind == "Private key" and not valid_private_key_block(match.group(0)):
                        continue
                    redacted = redact(match.group(0), kind)
                    if not any(item["type"] == kind and item["source"] == source and item["redacted"] == redacted for item in secret_hits):
                        secret_hits.append({
                            "type": kind,
                            "redacted": redacted,
                            "value": match.group(0)[:2000],
                            "source": source,
                        })
                    break
        if len(urls) < MAX_URLS and URL_RE.search(value):
            for raw in URL_RE.findall(value):
                try:
                    parsed = urlsplit(raw)
                except ValueError:
                    continue
                if not is_application_url(parsed):
                    continue
                host = (parsed.hostname or "").lower()
                entry = {
                    "scheme": parsed.scheme.lower(),
                    "host": host,
                    "path": (parsed.path or "")[:120],
                }
                key = (entry["scheme"], entry["host"], entry["path"])
                if not any((item["scheme"], item["host"], item["path"]) == key for item in urls):
                    urls.append(entry)
                if len(urls) >= MAX_URLS:
                    break
        for key, needles in API_NEEDLES.items():
            if any(needle in value for needle in needles):
                api_hits[key] = True
        for name, needles in TRACKER_PREFIXES.items():
            if any(needle in value for needle in needles):
                api_hits["trackers"].add(name)
        lowered_value = value.lower()
        for key, needles in DEFENSE_PATTERNS.items():
            if any(needle in lowered_value for needle in needles):
                api_hits["defenses"].add(key)
        collect_ip_addresses(value, api_hits)
        for uri in CONTENT_URI_RE.findall(value):
            api_hits["content_uris"].add(uri[:300])
        for needle in WEAK_CRYPTO:
            if needle in value:
                api_hits["weak_crypto"].add(needle.strip("/"))
        for needle in PII_NEEDLES:
            if needle in lowered_value:
                api_hits["pii_strings"].add(needle)
        if string_hits is not None:
            reasons = string_reasons(value)
            if reasons:
                record_string_hit(string_hits, source, index, value, reasons)
        if class_names is not None and isinstance(value, str) and value.startswith("L") and value.endswith(";") and "/" in value:
            class_names.append(value)
            for prefix, marker in CLASS_MARKERS.items():
                if value.startswith(prefix):
                    api_hits["class_markers"].add(marker)
    # DEX string tables can split a PEM header from its body. Scan the raw DEX
    # as a fallback so the Vault receives the complete private key, not just the
    # BEGIN line.
    if len(secret_hits) < MAX_SECRET_HITS:
        pem_re = re.compile(
            rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]{0,12000}?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
        )
        for match in pem_re.finditer(data):
            raw = match.group(0).replace(b"\x00", b"")
            text = raw.decode("utf-8", "replace")
            lines = [
                line for line in text.splitlines()
                if line.startswith("-----") or re.fullmatch(r"[A-Za-z0-9+/=]+", line.strip())
            ]
            value_text = "\n".join(lines).strip()
            if not value_text or not valid_private_key_block(value_text):
                continue
            existing = next(
                (item for item in secret_hits if item["type"] == "Private key" and item["source"] == source),
                None,
            )
            if existing:
                existing["value"] = value_text[:12000]
                existing["redacted"] = redact(value_text, "Private key")
            else:
                secret_hits.append({
                    "type": "Private key",
                    "redacted": redact(value_text, "Private key"),
                    "value": value_text[:12000],
                    "source": source,
                })
            if len(secret_hits) >= MAX_SECRET_HITS:
                break
    return len(strings)


def container_file_entries(path, limit=5000):
    """List the container's entries for the APK explorer. Cheap and read-only."""
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
            entries = [
                {
                    "path": info.filename,
                    "size": info.file_size,
                    "compressed": info.compress_size,
                    "directory": info.is_dir(),
                }
                for info in infos[:limit]
            ]
            return {
                "count": len(infos),
                "truncated": len(infos) > limit,
                "entries": entries,
            }
    except Exception as exc:
        return {"count": 0, "truncated": False, "entries": [], "error": str(exc)[:300]}


def scan_apk(path):
    from androguard.core.apk import APK
    apk = APK(path)
    package = apk.get_package() or ""
    target = apk.get_target_sdk_version()
    manifest = apk.get_android_manifest_xml()
    facts = collect_manifest(manifest, package, target)
    facts.update({
        "app_name": apk.get_app_name() or None,
        "version_name": apk.get_androidversion_name() or None,
        "version_code": apk.get_androidversion_code() or None,
        "min_sdk": apk.get_min_sdk_version() or facts.get("min_sdk"),
        "target_sdk": apk.get_target_sdk_version() or facts.get("target_sdk"),
        "signing": collect_signing(apk),
    })
    files = list(apk.get_files())
    dex_files = [name for name in files if name.lower().endswith(".dex")]
    native_libraries = [name for name in files if name.lower().endswith(".so")]
    strings_seen = [0]
    secret_hits = []
    urls = []
    api_hits = empty_api_hits()
    string_hits = []
    class_names = []
    dex_strings = 0
    collect_defense_paths(files, api_hits)
    for name in dex_files[:20]:
        try:
            dex_strings += scan_dex_bytes(apk.get_file(name), name, strings_seen, secret_hits, urls, api_hits, string_hits, class_names)
        except Exception as exc:
            facts.setdefault("errors", []).append(f"DEX parse failed for {name}: {exc}")
    native_signals = set()
    native_hits = []
    native_scanned = []
    for name in native_libraries:
        if os.path.basename(name).lower() not in NATIVE_SCAN_LIBS:
            continue
        try:
            data = apk.get_file(name)
            if not data or len(data) > MAX_NATIVE_BYTES:
                continue
            scan_native_bytes(data, name, native_signals, native_hits)
            native_scanned.append(name)
        except Exception as exc:
            facts.setdefault("errors", []).append(f"Native scan failed for {name}: {exc}")
    asset_count = 0
    for name in files:
        lower = name.lower()
        if asset_count >= 200:
            break
        if not (lower.startswith("assets/") or lower.startswith("res/raw/")) and "/assets/" not in lower:
            continue
        if os.path.splitext(lower)[1] not in ASSET_TEXT_EXTENSIONS:
            continue
        try:
            data = apk.get_file(name)
            if not data or len(data) > 256 * 1024 or b"\0" in data[:4096]:
                continue
            scan_text_blob(data.decode("utf-8", "ignore"), name, secret_hits, urls, api_hits, string_hits)
            asset_count += 1
        except Exception as exc:
            facts.setdefault("errors", []).append(f"Asset read failed for {name}: {exc}")
    try:
        manifest_evidence = manifest_xml_text(manifest)
    except Exception:
        manifest_evidence = None
    obfuscation = obfuscation_stats(class_names)
    mapping_name = find_mapping_file(files)
    mapping_text = ""
    mapping_entries = 0
    if mapping_name:
        mapping_text, mapping_entries = read_mapping(apk, mapping_name)
    should_decompile = DEOBFUSCATE == "force" or (DEOBFUSCATE != "false" and (obfuscation["detected"] or mapping_name))
    decompilation = decompile_with_jadx(path) if should_decompile else {"decompiled": False, "files": 0, "error": None}
    deobfuscation = {
        **obfuscation,
        "mapping_file": mapping_name,
        "mapping_entries": mapping_entries,
        "decompiled": bool(decompilation.get("decompiled")),
        "decompiled_files": int(decompilation.get("files") or 0),
        "decompiled_path": "_decompiled" if decompilation.get("decompiled") else None,
        "error": decompilation.get("error") or None,
        "note": (
            "Obfuscated identifiers were detected; jadx --deobf normalized generated names. No mapping.txt was found, so original class and method names cannot be restored."
            if obfuscation["detected"] else
            "No strong obfuscation signal was detected; source-level checks ran on the available artifacts."
        ),
    }
    pairip_component = any(
        "pairip" in str(item.get("name") or "").lower()
        for group in (facts.get("components") or {}).values()
        for item in (group or [])
    )
    if pairip_component:
        api_hits["pairip"] = True

    return {
        "format": "apk",
        "package": package,
        "app_name": facts.get("app_name"),
        "version_name": facts.get("version_name"),
        "version_code": facts.get("version_code"),
        "min_sdk": facts.get("min_sdk"),
        "target_sdk": facts.get("target_sdk"),
        "compile_sdk": facts.get("compile_sdk"),
        "shared_user_id": facts.get("shared_user_id"),
        "permissions": facts.get("permissions", []),
        "features": facts.get("features", []),
        "components": facts.get("components", {}),
        "flags": facts.get("flags", {}),
        "signing": facts.get("signing", {}),
        "dex": {
            "files": len(dex_files),
            "strings": dex_strings,
            "strings_scanned": strings_seen[0],
            "secret_hits": secret_hits,
            "urls": urls,
            "api_hits": {
                **api_hits,
                "weak_crypto": sorted(api_hits["weak_crypto"]),
                "trackers": sorted(api_hits["trackers"]),
                "ip_addresses": sorted(api_hits["ip_addresses"]),
                "token_in_url_hosts": sorted(api_hits["token_in_url_hosts"]),
                "content_uris": sorted(api_hits["content_uris"]),
                "class_markers": sorted(api_hits["class_markers"]),
                "pii_strings": sorted(api_hits["pii_strings"]),
                "defenses": sorted(api_hits["defenses"]),
            },
        },
        "defenses": summarize_defenses(api_hits, deobfuscation, native_signals),
        "native_libraries": native_libraries[:120],
        "native": {
            "libraries_scanned": native_scanned,
            "signals": sorted(native_signals),
        },
        "files": len(files),
        "file_entries": container_file_entries(path),
        "errors": facts.get("errors", []),
        "deobfuscation": deobfuscation,
        "_evidence": {
            "manifest_xml": manifest_evidence,
            "string_hits": string_hits,
            "native_hits": native_hits,
            "certificates": facts.get("signing", {}).get("certificates", []),
            "mapping_text": mapping_text,
        },
    }


def extract_apks(container, temp_dir):
    apks = []
    with zipfile.ZipFile(container) as archive:
        for info in archive.infolist():
            if info.is_dir() or not info.filename.lower().endswith(".apk"):
                continue
            name = info.filename.replace("\\", "/")
            target = os.path.abspath(os.path.join(temp_dir, name))
            if os.path.commonpath([os.path.abspath(temp_dir), target]) != os.path.abspath(temp_dir):
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with archive.open(info) as source, open(target, "wb") as destination:
                shutil.copyfileobj(source, destination)
            apks.append(target)
    return apks


def split_file_entries(container, apk_paths, temp_dir, limit=5000):
    """List the outer split set and the contents of every nested split APK.

    The explorer previously showed only the outer container, so searching for
    `assemblies` in an APKS file returned nothing even though the managed
    assemblies were inside a configuration split. Nested paths use the
    `split.apk!/path` form understood by the file preview route.
    """
    entries = []
    truncated = False
    try:
        with zipfile.ZipFile(container) as outer:
            for info in outer.infolist():
                entries.append({
                    "path": info.filename,
                    "size": info.file_size,
                    "compressed": info.compress_size,
                    "directory": info.is_dir(),
                    "split": None,
                })
    except Exception:
        pass
    for path in apk_paths:
        if len(entries) >= limit:
            truncated = True
            break
        name = os.path.relpath(path, temp_dir).replace(os.sep, "/")
        try:
            with zipfile.ZipFile(path) as inner:
                for info in inner.infolist():
                    if len(entries) >= limit:
                        truncated = True
                        break
                    entries.append({
                        "path": f"{name}!/{info.filename}",
                        "size": info.file_size,
                        "compressed": info.compress_size,
                        "directory": info.is_dir(),
                        "split": name,
                    })
        except Exception:
            continue
    return {
        "count": len(entries),
        "truncated": truncated,
        "entries": entries[:limit],
        "scope": "split",
    }


def scan_split(container):
    temp_dir = tempfile.mkdtemp(prefix="apk-split-")
    try:
        apk_paths = extract_apks(container, temp_dir)
        if not apk_paths:
            return {"format": "split", "errors": ["No APK files were found in the bundle."]}
        results = []
        for path in apk_paths:
            try:
                results.append(scan_apk(path))
            except Exception as exc:
                results.append({"format": "apk", "errors": [f"Could not parse {os.path.basename(path)}: {exc}"]})
        base = next((item for item in results if not item.get("errors") and item.get("components", {}).get("activities")), results[0])
        merged = dict(base)
        merged["format"] = "split"
        merged["split_count"] = len(results)
        merged["dex"] = {
            "files": sum(int(item.get("dex", {}).get("files", 0)) for item in results),
            "strings": sum(int(item.get("dex", {}).get("strings", 0)) for item in results),
            "strings_scanned": sum(int(item.get("dex", {}).get("strings_scanned", 0)) for item in results),
            "secret_hits": [hit for item in results for hit in item.get("dex", {}).get("secret_hits", [])][:MAX_SECRET_HITS],
            "urls": [url for item in results for url in item.get("dex", {}).get("urls", [])][:MAX_URLS],
            "api_hits": {
                "webview_debugging": any(item.get("dex", {}).get("api_hits", {}).get("webview_debugging") for item in results),
                "javascript_interface": any(item.get("dex", {}).get("api_hits", {}).get("javascript_interface") for item in results),
                "trust_all_certificates": any(item.get("dex", {}).get("api_hits", {}).get("trust_all_certificates") for item in results),
                "insecure_random": any(item.get("dex", {}).get("api_hits", {}).get("insecure_random") for item in results),
                "logging": any(item.get("dex", {}).get("api_hits", {}).get("logging") for item in results),
                "raw_sql": any(item.get("dex", {}).get("api_hits", {}).get("raw_sql") for item in results),
                "world_readable_storage": any(item.get("dex", {}).get("api_hits", {}).get("world_readable_storage") for item in results),
                "external_storage": any(item.get("dex", {}).get("api_hits", {}).get("external_storage") for item in results),
                "temp_file": any(item.get("dex", {}).get("api_hits", {}).get("temp_file") for item in results),
                "clipboard": any(item.get("dex", {}).get("api_hits", {}).get("clipboard") for item in results),
                "webview_javascript": any(item.get("dex", {}).get("api_hits", {}).get("webview_javascript") for item in results),
                "certificate_pinning": any(item.get("dex", {}).get("api_hits", {}).get("certificate_pinning") for item in results),
                "command_exec": any(item.get("dex", {}).get("api_hits", {}).get("command_exec") for item in results),
                "cat_command": any(item.get("dex", {}).get("api_hits", {}).get("cat_command") for item in results),
                "device_identifiers": any(item.get("dex", {}).get("api_hits", {}).get("device_identifiers") for item in results),
                "sms_send": any(item.get("dex", {}).get("api_hits", {}).get("sms_send") for item in results),
                "contacts_read": any(item.get("dex", {}).get("api_hits", {}).get("contacts_read") for item in results),
                "local_file_read": any(item.get("dex", {}).get("api_hits", {}).get("local_file_read") for item in results),
                "root_detection": any(item.get("dex", {}).get("api_hits", {}).get("root_detection") for item in results),
                "emulator_detection": any(item.get("dex", {}).get("api_hits", {}).get("emulator_detection") for item in results),
                "integrity_check": any(item.get("dex", {}).get("api_hits", {}).get("integrity_check") for item in results),
                "debugger_check": any(item.get("dex", {}).get("api_hits", {}).get("debugger_check") for item in results),
                "tamper_check": any(item.get("dex", {}).get("api_hits", {}).get("tamper_check") for item in results),
                "pairip": any(item.get("dex", {}).get("api_hits", {}).get("pairip") for item in results),
                "binder_service": any(item.get("dex", {}).get("api_hits", {}).get("binder_service") for item in results),
                "binder_caller_check": any(item.get("dex", {}).get("api_hits", {}).get("binder_caller_check") for item in results),
                "dynamic_code_loading": any(item.get("dex", {}).get("api_hits", {}).get("dynamic_code_loading") for item in results),
                "license_check": any(item.get("dex", {}).get("api_hits", {}).get("license_check") for item in results),
                "weak_tls_protocol": any(item.get("dex", {}).get("api_hits", {}).get("weak_tls_protocol") for item in results),
                "mixed_content": any(item.get("dex", {}).get("api_hits", {}).get("mixed_content") for item in results),
                "keystore_use": any(item.get("dex", {}).get("api_hits", {}).get("keystore_use") for item in results),
                "predictable_key_material": any(item.get("dex", {}).get("api_hits", {}).get("predictable_key_material") for item in results),
                "token_in_url": any(item.get("dex", {}).get("api_hits", {}).get("token_in_url") for item in results),
                "token_in_url_hosts": sorted({host for item in results for host in item.get("dex", {}).get("api_hits", {}).get("token_in_url_hosts", [])}),
                "staging_endpoint": any(item.get("dex", {}).get("api_hits", {}).get("staging_endpoint") for item in results),
                "defenses": sorted({value for item in results for value in item.get("dex", {}).get("api_hits", {}).get("defenses", [])}),
                "weak_crypto": sorted({value for item in results for value in item.get("dex", {}).get("api_hits", {}).get("weak_crypto", [])}),
                "trackers": sorted({value for item in results for value in item.get("dex", {}).get("api_hits", {}).get("trackers", [])}),
                "ip_addresses": sorted({value for item in results for value in item.get("dex", {}).get("api_hits", {}).get("ip_addresses", [])}),
                "content_uris": sorted({value for item in results for value in item.get("dex", {}).get("api_hits", {}).get("content_uris", [])}),
                "class_markers": sorted({value for item in results for value in item.get("dex", {}).get("api_hits", {}).get("class_markers", [])}),
                "pii_strings": sorted({value for item in results for value in item.get("dex", {}).get("api_hits", {}).get("pii_strings", [])}),
            },
        }
        merged["defenses"] = summarize_defenses(merged["dex"]["api_hits"], merged.get("deobfuscation"), merged.get("native", {}).get("signals"))
        merged["native_libraries"] = [lib for item in results for lib in item.get("native_libraries", [])][:200]
        native_signals = set()
        native_scanned = []
        for item in results:
            native = item.get("native") or {}
            native_signals.update(native.get("signals", []))
            native_scanned.extend(native.get("libraries_scanned", []))
        merged["native"] = {
            "libraries_scanned": native_scanned[:50],
            "signals": sorted(native_signals),
        }
        merged["files"] = sum(int(item.get("files", 0)) for item in results)
        merged["file_entries"] = split_file_entries(container, apk_paths, temp_dir)
        merged["file_entries_scope"] = "split"
        merged["errors"] = [error for item in results for error in item.get("errors", [])]
        evidence = {"manifest_xml": None, "string_hits": [], "native_hits": [], "certificates": [], "mapping_text": ""}
        for item in results:
            item_evidence = item.pop("_evidence", None) or {}
            if not evidence["manifest_xml"] and item_evidence.get("manifest_xml"):
                evidence["manifest_xml"] = item_evidence["manifest_xml"]
            if not evidence["mapping_text"] and item_evidence.get("mapping_text"):
                evidence["mapping_text"] = item_evidence["mapping_text"]
            evidence["string_hits"].extend(item_evidence.get("string_hits", []))
            evidence["native_hits"].extend(item_evidence.get("native_hits", []))
            evidence["certificates"].extend(item_evidence.get("certificates", []))
        evidence["string_hits"] = evidence["string_hits"][:MAX_EVIDENCE_STRINGS]
        evidence["native_hits"] = evidence["native_hits"][:MAX_EVIDENCE_STRINGS]
        merged["_evidence"] = evidence
        merged["deobfuscation"] = base.get("deobfuscation") or {
            "detected": False,
            "decompiled": False,
            "note": "Split package analysis scans DEX strings; decompilation is only performed for single APKs.",
        }
        return merged
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def dump_aab_manifest(path):
    if not os.path.exists(BUNDLETOOL_JAR):
        raise RuntimeError("bundletool.jar is not installed; AAB manifest parsing is unavailable.")
    result = subprocess.run(
        [JAVA_BIN, "-jar", BUNDLETOOL_JAR, "dump", "manifest", f"--bundle={path}"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "bundletool failed").strip()[:1200])
    return result.stdout


def scan_aab(path):
    import xml.etree.ElementTree as ET
    result = {
        "format": "aab",
        "signing": {"aab": True, "note": "AAB is a publishing format; APK signing is applied when the bundle is converted."},
        "errors": [],
    }
    try:
        manifest_xml = dump_aab_manifest(path)
        manifest = ET.fromstring(manifest_xml)
        package = manifest.get("package") or ""
        target = None
        uses_sdk = manifest.find("uses-sdk")
        if uses_sdk is not None:
            target = uses_sdk.get(NS + "targetSdkVersion")
        facts = collect_manifest(manifest, package, target)
        result.update(facts)
    except Exception as exc:
        result["errors"].append(f"AAB manifest parse failed: {exc}")
        result.setdefault("components", {"activities": [], "services": [], "receivers": [], "providers": []})
        result.setdefault("flags", {})
        result.setdefault("permissions", [])
    dex_files = 0
    dex_strings = 0
    native = []
    strings_seen = [0]
    secret_hits = []
    urls = []
    api_hits = empty_api_hits()
    string_hits = []
    native_signals = set()
    native_hits = []
    native_scanned = []
    try:
        with zipfile.ZipFile(path) as archive:
            collect_defense_paths(archive.namelist(), api_hits)
            for info in archive.infolist():
                name = info.filename
                if name.lower().endswith(".dex") and "/dex/" in name:
                    dex_files += 1
                    try:
                        from androguard.core.dex import DEX
                        data = archive.read(info)
                        dex_strings += scan_dex_bytes(data, name, strings_seen, secret_hits, urls, api_hits, string_hits)
                    except Exception as exc:
                        result["errors"].append(f"DEX parse failed for {name}: {exc}")
                if name.lower().endswith(".so"):
                    native.append(name)
                    if os.path.basename(name).lower() in NATIVE_SCAN_LIBS and info.file_size <= MAX_NATIVE_BYTES:
                        try:
                            scan_native_bytes(archive.read(info), name, native_signals, native_hits)
                            native_scanned.append(name)
                        except Exception as exc:
                            result["errors"].append(f"Native scan failed for {name}: {exc}")
                lower = name.lower()
                if (lower.startswith("base/assets/") or "/assets/" in lower or lower.startswith("base/res/raw/")) and os.path.splitext(lower)[1] in ASSET_TEXT_EXTENSIONS:
                    try:
                        if info.file_size <= 256 * 1024:
                            data = archive.read(info)
                            if data and b"\0" not in data[:4096]:
                                scan_text_blob(data.decode("utf-8", "ignore"), name, secret_hits, urls, api_hits, string_hits)
                    except Exception as exc:
                        result["errors"].append(f"Asset read failed for {name}: {exc}")
    except Exception as exc:
        result["errors"].append(f"AAB container read failed: {exc}")
    result["dex"] = {
        "files": dex_files,
        "strings": dex_strings,
        "strings_scanned": strings_seen[0],
        "secret_hits": secret_hits,
        "urls": urls,
        "api_hits": {
            **api_hits,
            "weak_crypto": sorted(api_hits["weak_crypto"]),
            "trackers": sorted(api_hits["trackers"]),
            "ip_addresses": sorted(api_hits["ip_addresses"]),
            "content_uris": sorted(api_hits["content_uris"]),
            "class_markers": sorted(api_hits["class_markers"]),
            "pii_strings": sorted(api_hits["pii_strings"]),
            "defenses": sorted(api_hits["defenses"]),
        },
    }
    result["defenses"] = summarize_defenses(api_hits, None, native_signals)
    result["native_libraries"] = native[:120]
    result["native"] = {
        "libraries_scanned": native_scanned[:50],
        "signals": sorted(native_signals),
    }
    result["file_entries"] = container_file_entries(path)
    result["_evidence"] = {
        "manifest_xml": manifest_xml if "manifest_xml" in locals() else None,
        "string_hits": string_hits,
        "native_hits": native_hits,
        "certificates": [],
    }
    return result


def detect_kind(path):
    ext = os.path.splitext(path)[1].lower()
    if ext == ".aab":
        return "aab"
    if ext in (".apks", ".xapk", ".apkm"):
        return "split"
    if ext == ".apk":
        return "apk"
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
                if any(name.lower().endswith(".apk") for name in names):
                    return "split"
                if any(name.startswith("base/manifest/") for name in names):
                    return "aab"
                if "AndroidManifest.xml" in names and any(re.match(r"classes\d*\.dex$", name) for name in names):
                    return "apk"
    except Exception:
        pass
    return "unknown"


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"error": "Usage: apk-analyze.py <apk|aab|apks|xapk|apkm> [secrets-output]"}))
        return 2
    path = os.path.abspath(sys.argv[1])
    secrets_output = os.path.abspath(sys.argv[2]) if len(sys.argv) > 2 else None
    if not os.path.isfile(path):
        print(json.dumps({"error": f"File not found: {path}"}))
        return 2
    try:
        from loguru import logger
        logger.remove()
    except Exception:
        pass
    kind = detect_kind(path)
    try:
        if kind == "aab":
            data = scan_aab(path)
        elif kind == "split":
            data = scan_split(path)
        elif kind == "apk":
            data = scan_apk(path)
        else:
            data = {"format": "unknown", "errors": ["The uploaded file is not a recognized APK, AAB, APKS, or XAPK container."]}
    except Exception as exc:
        data = {"format": kind, "errors": [str(exc)]}
    evidence = data.pop("_evidence", None)
    try:
        write_evidence(evidence_dir_for(path), evidence)
    except Exception as exc:
        data.setdefault("errors", []).append(f"Evidence capture failed: {exc}")
    data["source_file"] = os.path.basename(path)
    data["generated_at"] = datetime.now(timezone.utc).isoformat()
    secret_hits = (data.get("dex") or {}).get("secret_hits") or []
    try:
        write_secrets_file(secrets_output, secret_hits)
        for hit in secret_hits:
            hit.pop("value", None)
    except Exception as exc:
        data.setdefault("errors", []).append(f"Secret capture failed: {exc}")
    print(json.dumps(data, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
