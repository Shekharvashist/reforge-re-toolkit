"""Static triage analysis: identify a target and collect evidence.

ReForge is a first-look tool. It does not decompile anything; it
answers "what is this file/app, what is inside it, and what should an
agent or human investigate next?" — with evidence for every claim.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import struct
import zipfile
from collections import Counter
from pathlib import Path

MAX_READ_BYTES = 64 * 1024 * 1024
MAX_DIR_FILES = 5000

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
KEYWORD_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|auth|login|license|"
    r"serial|debug|admin|private[_-]?key)",
    re.IGNORECASE,
)

MACHINES = {
    0x03: "x86", 0x3E: "x86-64", 0x28: "ARM", 0xB7: "AArch64",
    0xF3: "RISC-V", 0x08: "MIPS", 0x14: "PowerPC", 0x15: "PowerPC64",
}
PE_MACHINES = {
    0x014C: "x86", 0x8664: "x86-64", 0x01C0: "ARM", 0xAA64: "ARM64",
    0x0200: "IA-64",
}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def detect_type(data: bytes, name: str = "") -> str:
    if data.startswith(b"\x7fELF"):
        return "ELF executable/shared library"
    if data.startswith(b"MZ"):
        return "PE executable/DLL (Windows)"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                     b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                     b"\xca\xfe\xba\xbe"):
        return "Mach-O binary (macOS/iOS)"
    if data.startswith(b"PK\x03\x04"):
        lower = name.lower()
        if lower.endswith(".apk"):
            return "Android APK (ZIP container)"
        if lower.endswith((".jar", ".war", ".ear")):
            return "Java archive (ZIP container)"
        if lower.endswith(".ipa"):
            return "iOS IPA (ZIP container)"
        return "ZIP archive"
    if data.startswith(b"%PDF"):
        return "PDF document"
    if data.startswith(b"\x89PNG"):
        return "PNG image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG image"
    if data.startswith(b"GIF8"):
        return "GIF image"
    if data.startswith(b"SQLite format 3"):
        return "SQLite database"
    if data.startswith(b"dex\n"):
        return "Android DEX bytecode"
    if data.startswith(b"\xca\xfe\xba\xbe"):
        return "Java class file"
    sample = data[:4096]
    if sample and all(b in b"\t\n\r" or 32 <= b < 127 or b >= 128 for b in sample):
        return "Text / script"
    return "Unknown binary data"


def extract_strings(data: bytes, min_length: int = 5) -> list[str]:
    ascii_strings = re.findall(rb"[\x20-\x7e]{%d,}" % min_length, data)
    utf16_strings = re.findall(
        rb"(?:[\x20-\x7e]\x00){%d,}" % min_length, data
    )
    strings = [s.decode("ascii", "replace") for s in ascii_strings]
    strings += [s.decode("utf-16-le", "replace") for s in utf16_strings]
    seen: set[str] = set()
    unique = []
    for text in strings:
        if text not in seen:
            seen.add(text)
            unique.append(text)
    return unique


def interesting_strings(strings: list[str], limit: int = 25) -> dict:
    joined = "\n".join(strings)
    return {
        "urls": sorted(set(URL_RE.findall(joined)))[:limit],
        "emails": sorted(set(EMAIL_RE.findall(joined)))[:limit],
        "ip_addresses": sorted(set(IP_RE.findall(joined)))[:limit],
        "keyword_hits": [s for s in strings if KEYWORD_RE.search(s)][:limit],
    }


def parse_elf(data: bytes) -> dict:
    info: dict = {}
    if len(data) < 64:
        return info
    info["class"] = {1: "32-bit", 2: "64-bit"}.get(data[4], "unknown")
    endian = "<" if data[5] == 1 else ">"
    info["endianness"] = "little" if data[5] == 1 else "big"
    info["os_abi"] = data[7]
    e_type, e_machine = struct.unpack_from(endian + "HH", data, 16)
    info["type"] = {1: "relocatable", 2: "executable", 3: "shared object / PIE"}.get(
        e_type, str(e_type)
    )
    info["machine"] = MACHINES.get(e_machine, hex(e_machine))
    if data[4] == 2:
        entry, phoff, shoff = struct.unpack_from(endian + "QQQ", data, 24)
        phentsize, phnum = struct.unpack_from(endian + "HH", data, 54)
        shentsize, shnum = struct.unpack_from(endian + "HH", data, 58)
    else:
        entry, phoff, shoff = struct.unpack_from(endian + "III", data, 24)
        phentsize, phnum = struct.unpack_from(endian + "HH", data, 42)
        shentsize, shnum = struct.unpack_from(endian + "HH", data, 46)
    info["entry_point"] = hex(entry)
    info["program_headers"] = phnum
    info["section_headers"] = shnum
    info["has_section_table"] = shoff > 0 and shnum > 0
    return info


def parse_pe(data: bytes) -> dict:
    info: dict = {}
    if len(data) < 0x40:
        return info
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        info["note"] = "MZ header present but PE signature not found"
        return info
    machine, num_sections, timestamp = struct.unpack_from(
        "<HHI", data, pe_offset + 4
    )
    optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    info["machine"] = PE_MACHINES.get(machine, hex(machine))
    info["sections"] = num_sections
    info["timestamp"] = timestamp
    optional_offset = pe_offset + 24
    magic = struct.unpack_from("<H", data, optional_offset)[0]
    info["format"] = {0x10B: "PE32", 0x20B: "PE32+"}.get(magic, hex(magic))
    section_offset = optional_offset + optional_size
    sections = []
    for index in range(min(num_sections, 32)):
        offset = section_offset + index * 40
        if offset + 40 > len(data):
            break
        raw_name = data[offset : offset + 8].split(b"\x00")[0]
        virtual_size, _, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", data, offset + 8
        )
        section_data = data[raw_ptr : raw_ptr + raw_size] if raw_size else b""
        sections.append(
            {
                "name": raw_name.decode("ascii", "replace"),
                "virtual_size": virtual_size,
                "raw_size": raw_size,
                "entropy": round(shannon_entropy(section_data), 3),
            }
        )
    info["section_details"] = sections
    return info


def parse_zip(path: Path) -> dict:
    info: dict = {}
    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            info["entry_count"] = len(entries)
            info["uncompressed_size"] = sum(e.file_size for e in entries)
            names = [e.filename for e in entries]
            info["sample_entries"] = names[:30]
            info["has_android_manifest"] = "AndroidManifest.xml" in names
            info["dex_files"] = [n for n in names if n.endswith(".dex")]
            info["native_libraries"] = [n for n in names if n.endswith(".so")][:20]
            info["jar_manifest"] = "META-INF/MANIFEST.MF" in names
    except zipfile.BadZipFile:
        info["note"] = "ZIP signature present but archive is unreadable"
    return info


def _findings(report: dict) -> list[dict]:
    findings = []
    entropy = report.get("entropy", 0)
    if entropy > 7.2:
        findings.append({
            "claim": "Content looks packed, compressed or encrypted",
            "evidence": f"Overall Shannon entropy is {entropy:.2f} / 8.00",
            "confidence": "medium",
        })
    details = report.get("format_details", {})
    if details.get("dex_files"):
        findings.append({
            "claim": "This is an Android app; logic lives in DEX bytecode",
            "evidence": f"DEX files: {', '.join(details['dex_files'][:5])}",
            "confidence": "high",
        })
    if details.get("native_libraries"):
        findings.append({
            "claim": "App ships native code; some logic may be in .so libraries",
            "evidence": f"{len(details['native_libraries'])} native libraries found",
            "confidence": "high",
        })
    urls = report.get("interesting_strings", {}).get("urls", [])
    if urls:
        findings.append({
            "claim": "Target references network endpoints",
            "evidence": f"{len(urls)} URL(s), first: {urls[0]}",
            "confidence": "high",
        })
    if report.get("kind", "").startswith("ELF") and not details.get("has_section_table"):
        findings.append({
            "claim": "ELF section table is stripped; symbols may be limited",
            "evidence": "Section header offset/count is zero",
            "confidence": "medium",
        })
    for section in details.get("section_details", []):
        if section["entropy"] > 7.2 and section["raw_size"] > 1024:
            findings.append({
                "claim": f"PE section {section['name']} looks packed/encrypted",
                "evidence": f"Section entropy {section['entropy']:.2f} / 8.00",
                "confidence": "medium",
            })
    return findings


def analyze_file(path: str | Path, strings_limit: int = 40) -> dict:
    path = Path(path)
    data = path.read_bytes()[:MAX_READ_BYTES]
    kind = detect_type(data, path.name)
    strings = extract_strings(data)
    report: dict = {
        "target": str(path),
        "kind": kind,
        "size_bytes": path.stat().st_size,
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data).hexdigest(),
        "entropy": round(shannon_entropy(data), 3),
        "strings_count": len(strings),
        "sample_strings": strings[:strings_limit],
        "interesting_strings": interesting_strings(strings),
        "format_details": {},
        "limitations": [
            "Static triage only: no code was executed or decompiled.",
            "String and entropy hints suggest where to look; they do not "
            "prove behaviour.",
        ],
        "next_questions": [
            "Which feature or behaviour do you want to understand?",
            "Is there a matching source, symbol file or older version to compare?",
        ],
    }
    if kind.startswith("ELF"):
        report["format_details"] = parse_elf(data)
    elif kind.startswith("PE"):
        report["format_details"] = parse_pe(data)
    elif "ZIP" in kind or "APK" in kind or "archive" in kind:
        report["format_details"] = parse_zip(path)
    report["findings"] = _findings(report)
    return report


def analyze_directory(path: str | Path) -> dict:
    path = Path(path)
    files = []
    for entry in sorted(path.rglob("*")):
        if entry.is_file():
            files.append(entry)
            if len(files) >= MAX_DIR_FILES:
                break
    extensions = Counter(
        (f.suffix.lower() or "(none)") for f in files
    ).most_common(15)
    total_size = sum(f.stat().st_size for f in files)
    largest = sorted(files, key=lambda f: f.stat().st_size, reverse=True)[:10]

    package: dict = {}
    package_json = path / "package.json"
    if package_json.exists():
        try:
            raw = json.loads(package_json.read_text(encoding="utf-8", errors="replace"))
            package = {
                "name": raw.get("name"),
                "version": raw.get("version"),
                "main": raw.get("main"),
                "dependencies": sorted((raw.get("dependencies") or {}).keys()),
                "dev_dependencies": sorted((raw.get("devDependencies") or {}).keys()),
                "scripts": sorted((raw.get("scripts") or {}).keys()),
            }
        except json.JSONDecodeError:
            package = {"note": "package.json exists but is not valid JSON"}

    names = {f.name for f in files}
    hints = []
    if "package.json" in names:
        hints.append("Node.js / Electron-style app layout")
    if any(f.suffix == ".asar" for f in files):
        hints.append("Electron app.asar archive present")
    if "AndroidManifest.xml" in names:
        hints.append("Android project/app layout")
    if "index.html" in names:
        hints.append("Web app entry point (index.html)")

    report = {
        "target": str(path),
        "kind": "Directory / app bundle",
        "file_count": len(files),
        "total_size_bytes": total_size,
        "extensions": dict(extensions),
        "largest_files": [
            {"path": str(f.relative_to(path)), "size_bytes": f.stat().st_size}
            for f in largest
        ],
        "package_json": package,
        "layout_hints": hints,
        "findings": [
            {
                "claim": hint,
                "evidence": "Matching files found in directory tree",
                "confidence": "high",
            }
            for hint in hints
        ],
        "limitations": [
            "Directory triage only: file contents were not executed.",
            f"Scan capped at {MAX_DIR_FILES} files.",
        ],
        "next_questions": [
            "Which feature's code path should be traced first?",
            "Is this a debug or release build?",
        ],
    }
    return report


def analyze_target(path: str | Path) -> dict:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Target not found: {path}")
    if path.is_dir():
        return analyze_directory(path)
    return analyze_file(path)
