#!/usr/bin/env python3
"""Run heuristic APK pseudo-mapping on a JADX Java source tree.

Read-only over the decoded sources. Writes pseudo_mapping.json,
pseudo_mapping.csv and report.md into --out only when the app classes look
obfuscated. Prints a small JSON status summary on stdout for the Node review
pipeline; progress and errors stay on stderr.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import apk_unmangler  # noqa: E402

# Keep the pseudo-mapping focused on app code rather than bundled SDKs. These
# match the defaults used by xapk_tool.py's automatic unmangle integration.
DEFAULT_EXCLUDES = (
    "android.", "androidx.", "kotlin.", "kotlinx.", "javax.", "org.jetbrains.",
    "org.intellij.", "org.apache.", "org.json.", "org.xmlpull.", "org.w3c.",
    "com.google.android.material.", "com.google.android.gms.", "com.google.firebase.",
    "com.google.gson.", "com.google.common.", "com.google.protobuf.",
    "okhttp3.", "okio.", "retrofit2.", "dagger.", "io.reactivex.", "io.grpc.",
    "com.bumptech.glide.", "com.squareup.", "com.airbnb.lottie.",
)

PACKAGE_RE = re.compile(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;", re.MULTILINE)
TYPE_RE = re.compile(r"\b(?:class|interface|enum|record)\s+([A-Za-z_$][\w$]*)")


def excluded(package, excludes):
    value = str(package or "")
    return any(
        value == prefix.rstrip(".") or value.startswith(prefix)
        for prefix in excludes
    )


def detect_obfuscation(root, excludes):
    total = 0
    obfuscated = 0
    files = 0
    for path in sorted(Path(root).rglob("*.java")):
        if path.name in ("R.java", "BuildConfig.java"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = PACKAGE_RE.search(text)
        package = match.group(1) if match else ""
        if excluded(package, excludes):
            continue
        files += 1
        for type_match in TYPE_RE.finditer(text):
            name = type_match.group(1)
            total += 1
            if apk_unmangler.is_obfuscated_name(name, aggressive=False):
                obfuscated += 1
    ratio = (obfuscated / total) if total else 0.0
    detected = (total >= 5 and ratio >= 0.30) or (total >= 3 and obfuscated == total)
    return {
        "files": files,
        "classes": total,
        "obfuscated_classes": obfuscated,
        "ratio": round(ratio, 3),
        "obfuscated": detected,
        "reason": "high obfuscated-class ratio" if detected else "not enough obfuscated class names",
    }


def emit(payload):
    print(json.dumps(payload, ensure_ascii=False))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_dir", help="JADX Java source tree (for example _decompiled/app-sources)")
    parser.add_argument("--out", required=True, help="output directory for pseudo_mapping.json/.csv and report.md")
    parser.add_argument("--include-libraries", action="store_true", help="do not exclude bundled SDK package prefixes")
    parser.add_argument("--aggressive", action="store_true", help="treat more short names as obfuscated")
    parser.add_argument("--min-confidence", type=float, default=0.0)
    args = parser.parse_args(argv)

    source = Path(args.source_dir).expanduser().resolve()
    out_dir = Path(args.out).expanduser().resolve()
    if not source.is_dir():
        emit({"status": "skipped_no_sources", "reason": "decompiled Java source directory is unavailable"})
        return 0

    excludes = () if args.include_libraries else DEFAULT_EXCLUDES
    detection = detect_obfuscation(source, excludes)
    if detection["classes"] == 0:
        emit({"status": "skipped_no_sources", "reason": "no app Java classes found", "detection": detection})
        return 0
    if not detection["obfuscated"]:
        emit({"status": "skipped_not_obfuscated", "reason": detection["reason"], "detection": detection})
        return 0

    result = apk_unmangler.analyze_and_write(
        source,
        str(source),
        out_dir,
        aggressive=args.aggressive,
        min_confidence=args.min_confidence,
        exclude_packages=tuple(excludes),
    )
    summary = result["summary"]
    emit({
        "status": "generated",
        "reason": detection["reason"],
        "detection": detection,
        "summary": {
            "files_analyzed": summary["files_analyzed"],
            "classes_analyzed": summary["classes_analyzed"],
            "methods_analyzed": summary["methods_analyzed"],
            "fields_analyzed": summary["fields_analyzed"],
            "obfuscated_classes": summary["obfuscated_classes"],
            "obfuscated_methods": summary["obfuscated_methods"],
            "obfuscated_fields": summary["obfuscated_fields"],
            "class_suggestions": summary["class_suggestions"],
            "method_suggestions": summary["method_suggestions"],
            "field_suggestions": summary["field_suggestions"],
            "parse_errors": len(summary.get("parse_errors") or []),
        },
    })
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
