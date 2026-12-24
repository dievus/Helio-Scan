#!/usr/bin/env python3
"""Generate synthetic IPA fixtures for HelioScan iOS testing.

The fixtures are intentionally inert. They contain no executable code: the
Mach-O file is a minimal header plus string table so the static analyzer can
exercise binary metadata and string signatures without running anything.

Usage:
    python3 demo/ios/generate-demo-ipa.py
"""

import os
import plistlib
import struct
import zipfile
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))


def macho(strings):
    table = ("\x00".join(strings) + "\x00").encode()
    header_size = 32
    seg_cmd_size = 72 + 80
    dylib_name = b"/usr/lib/libSystem.B.dylib\x00"
    dylib_cmd_size = (24 + len(dylib_name) + 7) & ~7
    build_cmd_size = 24
    enc_cmd_size = 24
    sizeofcmds = seg_cmd_size + dylib_cmd_size + build_cmd_size + enc_cmd_size
    text_off = 0x400
    text_size = len(table)
    file_size = text_off + text_size
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 4, sizeofcmds, 0x200000, 0)
    segment = struct.pack("<II16sQQQQiiII", 0x19, seg_cmd_size, b"__TEXT", 0x100000000, 0x1000, 0, file_size, 7, 5, 1, 0)
    section = struct.pack("<16s16sQQIIIIIIII", b"__cstring", b"__TEXT", 0x100000000 + text_off, text_size, text_off, 0, 0, 0, 0, 0, 0, 0)
    dylib = struct.pack("<IIIIII", 0xC, dylib_cmd_size, 24, 2, 0x10000, 0x10000)
    dylib += dylib_name + b"\x00" * (dylib_cmd_size - 24 - len(dylib_name))
    build = struct.pack("<IIIIII", 0x32, build_cmd_size, 2, 0x000C0000, 0x00110000, 0)
    encryption = struct.pack("<IIIIII", 0x2C, enc_cmd_size, 0x1000, 0x1000, 0, 0)
    blob = header + segment + section + dylib + build + encryption
    if len(blob) > text_off:
        raise SystemExit("Mach-O load commands do not fit")
    return blob + b"\x00" * (text_off - len(blob)) + table


def profile(expired, get_task_allow, suffix="demo"):
    expiration = datetime.now(timezone.utc) - timedelta(days=500) if expired else datetime.now(timezone.utc) + timedelta(days=365)
    entitlements = {
        "application-identifier": f"ABCDE12345.com.helioscan.{suffix}",
        "com.apple.developer.team-identifier": "ABCDE12345",
        "com.apple.security.application-groups": [f"group.com.helioscan.{suffix}"],
        "keychain-access-groups": [f"ABCDE12345.com.helioscan.{suffix}", "ABCDE12345.*"],
        "com.apple.developer.associated-domains": [f"applinks:{suffix}.example.com", f"webcredentials:{suffix}.example.com"],
        "aps-environment": "development" if get_task_allow else "production",
        "get-task-allow": bool(get_task_allow),
    }
    value = {
        "AppIDName": "HelioScan Demo",
        "ApplicationIdentifierPrefix": ["ABCDE12345"],
        "CreationDate": datetime.now(timezone.utc) - timedelta(days=30),
        "Platform": ["iOS"],
        "ExpirationDate": expiration,
        "Name": f"HelioScan Demo {suffix}",
        "TeamIdentifier": ["ABCDE12345"],
        "TeamName": "HelioScan Demo Team",
        "TimeToLive": 365,
        "UUID": "00000000-0000-0000-0000-0000000000" + ("01" if get_task_allow else "02"),
        "Version": 1,
        "Entitlements": entitlements,
    }
    if get_task_allow:
        value["ProvisionedDevices"] = ["00008030-000000000000000E"]
    else:
        value["ProvisionsAllDevices"] = False
    # CMS is not required for the static fixture; the analyzer extracts the
    # embedded XML plist exactly as it does for a real profile.
    return b"-----BEGIN CMS-----\\n" + plistlib.dumps(value, fmt=plistlib.FMT_XML) + b"\\n-----END CMS-----\\n"


def info_plist(vulnerable):
    value = {
        "CFBundleIdentifier": "com.helioscan.vulnerable" if vulnerable else "com.helioscan.hardened",
        "CFBundleDisplayName": "HelioScan Demo Vulnerable" if vulnerable else "HelioScan Demo Hardened",
        "CFBundleName": "HelioScanDemo",
        "CFBundleExecutable": "HelioScanDemo",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "42",
        "MinimumOSVersion": "12.0",
        "UIDeviceFamily": [1, 2],
        "DTPlatformName": "iphoneos",
        "DTSDKName": "iphoneos17.0",
        "LSApplicationQueriesSchemes": ["cydia", "sileo", "twitter"],
        "NSUserActivityTypes": ["com.helioscan.demo.activity"],
        "CFBundleURLTypes": [{
            "CFBundleURLName": "com.helioscan.demo",
            "CFBundleURLSchemes": ["helioscan-demo", "ssdemo"],
        }],
        "CFBundleDocumentTypes": [{
            "CFBundleTypeName": "HelioScan Document",
            "CFBundleTypeRole": "Editor",
            "LSItemContentTypes": ["public.data", "public.text"],
        }],
        "UIBackgroundModes": ["location", "fetch", "remote-notification"],
        "NSCameraUsageDescription": "Demo camera access.",
        "NSLocationWhenInUseUsageDescription": "Demo location access.",
        "NSFaceIDUsageDescription": "Demo Face ID access.",
        "ITSAppUsesNonExemptEncryption": False,
    }
    if vulnerable:
        value.update({
            "NSAppTransportSecurity": {
                "NSAllowsArbitraryLoads": True,
                "NSAllowsArbitraryLoadsInWebContent": True,
                "NSAllowsLocalNetworking": True,
                "NSExceptionDomains": {
                    "insecure.example.com": {
                        "NSExceptionAllowsInsecureHTTPLoads": True,
                        "NSExceptionMinimumTLSVersion": "TLSv1.0",
                        "NSIncludesSubdomains": True,
                    },
                    "legacy.example.com": {
                        "NSExceptionAllowsInsecureHTTPLoads": True,
                    },
                },
            },
            "UIFileSharingEnabled": True,
            "LSSupportsOpeningDocumentsInPlace": True,
        })
    else:
        value.update({
            "NSAppTransportSecurity": {
                "NSAllowsArbitraryLoads": False,
                "NSAllowsArbitraryLoadsInWebContent": False,
                "NSAllowsLocalNetworking": False,
            },
            "UIFileSharingEnabled": False,
            "LSSupportsOpeningDocumentsInPlace": False,
            "NSUserTrackingUsageDescription": "Demo tracking disclosure.",
        })
    return value


def privacy(vulnerable):
    value = {
        "NSPrivacyTracking": True if vulnerable else False,
        "NSPrivacyTrackingDomains": ["track.example.com"] if vulnerable else [],
        "NSPrivacyCollectedDataTypes": [
            {"NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeEmailAddress", "NSPrivacyCollectedDataTypeLinked": True},
            {"NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeDeviceID", "NSPrivacyCollectedDataTypeLinked": True},
        ],
        "NSPrivacyAccessedAPITypes": [] if vulnerable else [
            {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults", "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]},
        ],
    }
    return value


VULNERABLE_STRINGS = [
    "https://api.example.com/v1/session",
    "http://insecure.example.com/login",
    "http://10.0.2.2:8080/debug",
    "AKIAIOSFODNN7EXAMPLE",
    "secret_key=SuperSecretDemoValue12345",
    "CC_MD5",
    "CC_SHA1",
    "kCCAlgorithmDES",
    "kCCOptionECBMode",
    "kSecAttrAccessibleAlways",
    "kSecAttrAccessibleAfterFirstUnlock",
    "NSFileProtectionNone",
    "UIPasteboard",
    "UIWebView",
    "WKWebView",
    "addScriptMessageHandler",
    "loadFileURL",
    "TrustKit",
    "AFSecurityPolicy",
    "Cydia",
    "Sileo",
    "/Applications/Cydia.app",
    "ptrace",
    "PT_DENY_ATTACH",
    "TARGET_OS_SIMULATOR",
    "frida",
    "gum-js-loop",
    "cycript",
    "dlopen",
    "NSClassFromString",
    "NSLog",
    "NSUserDefaults",
    "sqlite3_open",
    "LAContext",
    "ATTrackingManager",
    "ASIdentifierManager",
    "advertisingIdentifier",
    "SecTrustEvaluate",
    "iXGuard",
    "Firebase",
    "Adjust",
    "AppsFlyer",
]

HARDENED_STRINGS = [
    "https://api.hardened.example.com/v1/session",
    "TrustKit",
    "SecTrustEvaluate",
    "Cydia",
    "/Applications/Cydia.app",
    "ptrace",
    "PT_DENY_ATTACH",
    "TARGET_OS_SIMULATOR",
    "frida",
    "gum-js-loop",
    "kSecAttrAccessibleWhenUnlockedThisDeviceOnly",
    "NSFileProtectionComplete",
    "LAContext",
    "NSURLSession",
    "SecItemAdd",
    "iXGuard",
    "Firebase",
]


def write_ipa(name, vulnerable):
    app = "Payload/HelioScanDemo.app"
    bundle = "com.helioscan.vulnerable" if vulnerable else "com.helioscan.hardened"
    info = info_plist(vulnerable)
    files = {
        f"{app}/Info.plist": plistlib.dumps(info, fmt=plistlib.FMT_XML),
        f"{app}/embedded.mobileprovision": profile(vulnerable, vulnerable, "vulnerable" if vulnerable else "hardened"),
        f"{app}/PrivacyInfo.xcprivacy": plistlib.dumps(privacy(vulnerable), fmt=plistlib.FMT_XML),
        f"{app}/_CodeSignature/CodeResources": b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>files</key><dict/></dict></plist>\n",
        f"{app}/HelioScanDemo": macho(VULNERABLE_STRINGS if vulnerable else HARDENED_STRINGS),
        f"{app}/Frameworks/Firebase.framework/Info.plist": plistlib.dumps({
            "CFBundleIdentifier": "com.google.firebase.core",
            "CFBundleShortVersionString": "10.22.0",
            "MinimumOSVersion": "13.0",
        }, fmt=plistlib.FMT_XML),
        f"{app}/Frameworks/Firebase.framework/Firebase": b"Firebase FIRAnalytics https://firebase.googleapis.com\n",
        f"{app}/Frameworks/Adjust.framework/Info.plist": plistlib.dumps({
            "CFBundleIdentifier": "com.adjust.sdk",
            "CFBundleShortVersionString": "5.0.0",
            "MinimumOSVersion": "12.0",
        }, fmt=plistlib.FMT_XML),
        f"{app}/Frameworks/Adjust.framework/Adjust": b"Adjust https://app.adjust.com\n",
        f"{app}/PlugIns/ShareExtension.appex/Info.plist": plistlib.dumps({
            "CFBundleIdentifier": f"{bundle}.share",
            "CFBundleDisplayName": "Share to HelioScan",
            "NSExtension": {
                "NSExtensionPointIdentifier": "com.apple.share-services",
                "NSExtensionPrincipalClass": "ShareViewController",
                "NSExtensionAttributes": {"NSExtensionActivationRule": "TRUEPREDICATE"},
            },
        }, fmt=plistlib.FMT_XML),
        f"{app}/en.lproj/Localizable.strings": b"\"welcome\" = \"Welcome\";\n\"debug_token\" = \"debug-token-should-not-ship\";\n",
    }
    target = os.path.join(HERE, name)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, data in files.items():
            archive.writestr(path, data)
    return target


if __name__ == "__main__":
    for name, vulnerable in [("HelioScan-Demo-Vulnerable.ipa", True), ("HelioScan-Demo-Hardened.ipa", False)]:
        print(write_ipa(name, vulnerable))
