#!/usr/bin/env python3
"""Extract framework-specific artifacts from an APK for review actions.

Usage: framework-extract.py <apk-or-zip> <action> <output-dir>

The script is deliberately bounded and read-only with respect to the input.
It writes extracted/decompiled artifacts under <output-dir> and prints a JSON
summary consumed by the API.
"""
import json
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from contextlib import ExitStack

MAX_FILES = 400
MAX_BYTES = 64 * 1024 * 1024
URL_RE = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)


def safe_name(value):
    text = str(value or "").replace("\\", "/").strip("/")
    text = re.sub(r"[^A-Za-z0-9._/-]+", "_", text)
    return text[:240] or "artifact"


def write_file(root, name, data):
    target = os.path.join(root, safe_name(name))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "wb") as handle:
        handle.write(data)
    return os.path.relpath(target, root).replace(os.sep, "/")


def decode(data):
    return data.decode("utf-8", "ignore")


def xalz_decompress(data):
    if data[:4] != b"XALZ":
        return data, False, None
    try:
        import lz4.block
    except Exception as error:
        return data, False, f"python lz4 is unavailable: {error}"
    if len(data) < 12:
        return data, False, "XALZ header is truncated"
    size = int.from_bytes(data[8:12], "little")
    try:
        return lz4.block.decompress(data[12:], uncompressed_size=size), True, None
    except Exception as error:
        return data, False, f"XALZ decompression failed: {error}"


def extract_elf_payload(data):
    """Return the loadable payload section from a .NET assembly store .so."""
    marker = data.find(b"XABA")
    if marker >= 0:
        return data[marker:]
    try:
        with tempfile.NamedTemporaryFile(suffix=".so", delete=False) as handle:
            handle.write(data)
            elf_path = handle.name
        out_path = elf_path + ".payload"
        subprocess.run(
            ["objcopy", "--dump-section=payload=" + out_path, elf_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60,
            check=False,
        )
        if os.path.exists(out_path):
            with open(out_path, "rb") as handle:
                payload = handle.read()
            os.unlink(out_path)
            os.unlink(elf_path)
            if payload[:4] == b"XABA":
                return payload
    except Exception:
        pass
    return None


def parse_xaba_store(data):
    """Parse an XABA assembly store into [(name, bytes)]."""
    if len(data) < 20 or data[:4] != b"XABA":
        return [], "missing XABA header"
    magic, version, entry_count, index_count, index_size = struct.unpack("<5I", data[:20])
    if entry_count <= 0 or entry_count > 10000:
        return [], f"invalid entry count {entry_count}"
    offset = 20 + index_size
    descriptors = []
    for _ in range(entry_count):
        if offset + 28 > len(data):
            return [], "descriptor table is truncated"
        fields = struct.unpack("<7I", data[offset:offset + 28])
        descriptors.append(fields)
        offset += 28
    names = []
    for _ in range(entry_count):
        if offset + 4 > len(data):
            return [], "name table is truncated"
        length = struct.unpack("<I", data[offset:offset + 4])[0]
        offset += 4
        if length <= 0 or length > 4096 or offset + length > len(data):
            return [], "invalid assembly name"
        names.append(data[offset:offset + length].decode("utf-8", "ignore"))
        offset += length
    assemblies = []
    for name, fields in zip(names, descriptors):
        mapping_index, data_offset, data_size, debug_offset, debug_size, config_offset, config_size = fields
        if data_offset <= 0 or data_size <= 0 or data_offset + data_size > len(data):
            continue
        blob = data[data_offset:data_offset + data_size]
        blob, decompressed, error = xalz_decompress(blob)
        if error:
            continue
        assemblies.append((name, blob))
    return assemblies, None


def run_monodis(dll_path, il_path):
    monodis = shutil.which("monodis")
    if not monodis:
        return None, "monodis is not installed"
    try:
        result = subprocess.run([monodis, dll_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, check=False)
        if result.returncode == 0 and result.stdout:
            os.makedirs(os.path.dirname(il_path), exist_ok=True)
            with open(il_path, "wb") as handle:
                handle.write(result.stdout)
            return result.stdout, None
        return None, (result.stderr or b"").decode("utf-8", "ignore")[:300]
    except Exception as error:
        return None, str(error)


def run_strings(path, max_bytes=MAX_BYTES):
    try:
        result = subprocess.run(
            ["strings", "-n", "6", path],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=60,
            check=False,
        )
        return result.stdout[:max_bytes].decode("utf-8", "ignore")
    except Exception:
        try:
            with open(path, "rb") as handle:
                raw = handle.read(max_bytes)
            return "\n".join(re.findall(rb"[\x20-\x7e]{6,}", raw)).decode("utf-8", "ignore")
        except Exception:
            return ""


def scan_text(text, action=None):
    urls = sorted(set(URL_RE.findall(text)))[:200]
    lower = text.lower()
    findings = []
    checks = [
        ("dotnet", "managed HTTP client", ("httpclient", "webrequest", "restclient")),
        ("dotnet", "managed SQL", ("sqlcommand", "sqlitecommand", "executequery", "fromsql")),
        ("dotnet", "managed crypto", ("aesmanaged", "rijndael", "md5", "sha1", "des")),
        ("dotnet", "managed authentication", ("authenticate", "authorization", "login", "jwt", "bearer")),
        ("flutter", "Dart HTTP client", ("httpclient", "package:http", "dio")),
        ("hermes", "JavaScript network/API", ("fetch(", "xmlhttprequest", "axios", "api/")),
        ("unity", "IL2CPP/managed API surface", ("il2cpp", "system.net", "unitywebrequest", "mono")),
        ("cordova", "WebView bridge/native plugin", ("cordova", "capacitor", "postmessage", "javascriptinterface")),
    ]
    for category, label, needles in checks:
        if action and category != action:
            continue
        if any(needle in lower for needle in needles):
            findings.append({"category": category, "label": label})
    return urls, findings


def artifact_record(root, path, label, kind):
    full = os.path.join(root, path)
    try:
        size = os.path.getsize(full)
    except OSError:
        size = 0
    return {"path": path, "label": label, "kind": kind, "bytes": size}


def is_assembly_store(name):
    lower = str(name or "").lower()
    return (
        ("assemblies" in lower or "assembly-store" in lower or "assembly_store" in lower)
        and lower.endswith((".blob", ".blob.so", ".so"))
    )


def extract_selected(archive, root, action):
    names = archive.namelist()
    if action == "dotnet":
        selected = [
            name for name in names
            if (
                name.lower().endswith((".dll", ".exe"))
                and (name.lower().startswith("assemblies/") or "/assemblies/" in name.lower() or (("/lib/" not in name.lower())))
            ) or is_assembly_store(name)
        ]
        return selected, "assemblies"
    if action == "flutter":
        selected = [
            name for name in names
            if name.startswith("assets/flutter_assets/") or name.endswith(("libapp.so", "libflutter.so"))
        ]
        return selected, "flutter"
    if action == "hermes":
        selected = [
            name for name in names
            if name.endswith(("index.android.bundle", "index.android.bundle.hbc", "main.jsbundle"))
        ]
        return selected, "hermes"
    if action == "unity":
        selected = [
            name for name in names
            if name.endswith(("global-metadata.dat", "libil2cpp.so"))
            or "/assets/bin/Data/Managed/" in name
        ]
        return selected, "unity"
    if action == "cordova":
        selected = [
            name for name in names
            if name.startswith(("assets/public/", "assets/www/"))
            and name.lower().endswith((".js", ".html", ".json", ".map"))
        ]
        return selected, "cordova"
    if action == "native":
        selected = [name for name in names if name.startswith("lib/") and name.endswith((".so", ".a"))]
        return selected, "native"
    selected = [name for name in names if name.lower().endswith((".dll", ".js", ".json", ".html", ".so"))]
    return selected, action


def choose_archive(outer, action):
    """Pick the nested split that actually contains the requested artifacts."""
    nested = [
        name for name in outer.namelist()
        if name.lower().endswith(".apk") and not name.startswith("META-INF/")
    ]
    best = None
    best_name = None
    best_score = 0
    for name in nested[:24]:
        try:
            data = outer.read(name)
            candidate = zipfile.ZipFile(io.BytesIO(data))
        except Exception:
            continue
        try:
            selected, _ = extract_selected(candidate, "", action)
            score = len(selected)
        except Exception:
            score = 0
        if score > best_score:
            if best is not None:
                best.close()
            best = candidate
            best_name = name
            best_score = score
        else:
            candidate.close()
    if best is not None and best_score > 0:
        return best, best_name
    if best is not None:
        best.close()
    return outer, None


def main():
    if len(sys.argv) < 4:
        print(json.dumps({"error": "Usage: framework-extract.py <apk> <action> <output-dir>"}))
        return 2
    apk_path, action, output_dir = sys.argv[1], sys.argv[2].lower(), sys.argv[3]
    os.makedirs(output_dir, exist_ok=True)
    if not zipfile.is_zipfile(apk_path):
        print(json.dumps({"error": "The uploaded package is not a ZIP/APK container."}))
        return 1
    artifacts = []
    urls = []
    findings = []
    notes = []
    with ExitStack() as stack:
        outer = stack.enter_context(zipfile.ZipFile(apk_path))
        archive, nested_name = choose_archive(outer, action)
        if archive is not outer:
            stack.enter_context(archive)
            notes.append(f"Extracted from nested split: {nested_name}")
        selected, folder = extract_selected(archive, output_dir, action)
        selected = selected[:MAX_FILES]
        if not selected:
            print(json.dumps({
                "ok": True,
                "action": action,
                "artifacts": [],
                "urls": [],
                "findings": [],
                "notes": [f"No {action} artifacts matched in this package."],
            }))
            return 0
        for name in selected:
            try:
                info = archive.getinfo(name)
                if info.file_size > MAX_BYTES:
                    notes.append(f"Skipped large artifact: {name}")
                    continue
                data = archive.read(name)
            except Exception as error:
                notes.append(f"Could not extract {name}: {error}")
                continue
            data, decompressed, error = xalz_decompress(data)
            if error:
                notes.append(f"{name}: {error}")
            if action == "dotnet" and is_assembly_store(name):
                payload = extract_elf_payload(data)
                assemblies, store_error = parse_xaba_store(payload) if payload else ([], "no XABA payload found")
                if store_error:
                    notes.append(f"{name}: {store_error}; extracted the raw store only")
                for assembly_name, assembly_data in assemblies:
                    rel = write_file(os.path.join(output_dir, folder), assembly_name, assembly_data)
                    artifacts.append(artifact_record(os.path.join(output_dir, folder), rel, assembly_name, "assembly"))
                    il_path = os.path.join(output_dir, "dotnet-il", safe_name(assembly_name).replace("/", "__") + ".il")
                    il, il_error = run_monodis(os.path.join(output_dir, folder, rel), il_path)
                    if il_error:
                        notes.append(f"{assembly_name}: {il_error}")
                    if il:
                        artifacts.append(artifact_record(output_dir, os.path.relpath(il_path, output_dir).replace(os.sep, "/"), f"{assembly_name} IL", "il"))
                        il_urls, il_findings = scan_text(decode(il), action)
                        urls.extend(il_urls)
                        findings.extend(il_findings)
                if not assemblies:
                    rel = write_file(os.path.join(output_dir, folder), name, data)
                    artifacts.append(artifact_record(os.path.join(output_dir, folder), rel, name, "store"))
                continue
            rel = write_file(os.path.join(output_dir, folder), name, data)
            artifacts.append(artifact_record(os.path.join(output_dir, folder), rel, name, "binary"))
            if action in ("dotnet", "flutter", "hermes", "unity", "cordova", "native"):
                text = decode(data)
                if action in ("flutter", "hermes", "unity", "cordova", "native"):
                    text = run_strings(os.path.join(output_dir, folder, rel))
                found_urls, found = scan_text(text, action)
                urls.extend(found_urls)
                findings.extend(found)
            if action == "dotnet" and name.lower().endswith((".dll", ".exe")):
                il_name = safe_name(name).replace("/", "__") + ".il"
                dll_path = os.path.join(output_dir, folder, safe_name(name))
                il_path = os.path.join(output_dir, "dotnet-il", il_name)
                os.makedirs(os.path.dirname(il_path), exist_ok=True)
                monodis = shutil.which("monodis")
                if monodis:
                    try:
                        result = subprocess.run(
                            [monodis, dll_path],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            timeout=120,
                            check=False,
                        )
                        if result.returncode == 0 and result.stdout:
                            with open(il_path, "wb") as handle:
                                handle.write(result.stdout)
                            artifacts.append(artifact_record(output_dir, os.path.relpath(il_path, output_dir).replace(os.sep, "/"), f"{name} IL", "il"))
                            il_urls, il_findings = scan_text(decode(result.stdout))
                            urls.extend(il_urls)
                            findings.extend(il_findings)
                        else:
                            notes.append(f"monodis failed for {name}: {(result.stderr or b'').decode('utf-8', 'ignore')[:300]}")
                    except Exception as error:
                        notes.append(f"monodis failed for {name}: {error}")
                else:
                    notes.append("monodis is not installed; managed assemblies were extracted but not disassembled.")
    unique_urls = sorted(set(urls))[:300]
    unique_findings = []
    seen = set()
    for finding in findings:
        key = (finding.get("category"), finding.get("label"))
        if key in seen:
            continue
        seen.add(key)
        unique_findings.append(finding)
    print(json.dumps({
        "ok": True,
        "action": action,
        "artifacts": artifacts[:200],
        "urls": unique_urls,
        "findings": unique_findings,
        "notes": notes[:50],
        "summary": f"Extracted {len(artifacts)} artifact(s), {len(unique_urls)} URL(s), {len(unique_findings)} managed/runtime signal(s).",
    }))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as error:
        print(json.dumps({"error": str(error)}))
        raise SystemExit(1)
