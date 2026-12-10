from __future__ import annotations

import hashlib
import math
import os
import re
from collections import Counter
from typing import Any, Dict, List, Tuple

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB

HIGH_RISK_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".msp", ".pif",
    ".com", ".cpl", ".jar", ".lnk", ".reg", ".iso", ".img",
}

MEDIUM_RISK_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm", ".dotm", ".zip", ".rar", ".7z",
    ".gz", ".tar", ".py", ".sh", ".php", ".html", ".htm", ".svg",
}

BENIGN_DOCUMENT_EXTENSIONS = {
    ".pdf", ".txt", ".csv", ".json", ".md", ".png", ".jpg", ".jpeg",
    ".gif", ".webp", ".docx", ".xlsx", ".pptx",
}

# (magic_prefix_bytes, detected_type_label, expected_extensions)
MAGIC_SIGNATURES: List[Tuple[bytes, str, set[str]]] = [
    (b"MZ", "Windows PE Executable (MZ)", {".exe", ".dll", ".scr", ".sys", ".cpl", ".ocx", ".msi"}),
    (b"\x7fELF", "Linux ELF Binary", {".elf", ".so", ".bin", ""}),
    (b"%PDF-", "PDF Document", {".pdf"}),
    (b"PK\x03\x04", "ZIP / Office OpenXML Archive", {".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".jar", ".apk"}),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", {".png"}),
    (b"\xff\xd8\xff", "JPEG Image", {".jpg", ".jpeg"}),
    (b"GIF87a", "GIF Image", {".gif"}),
    (b"GIF89a", "GIF Image", {".gif"}),
    (b"Rar!\x1a\x07", "RAR Archive", {".rar"}),
    (b"7z\xbc\xaf'\x1c", "7-Zip Archive", {".7z"}),
    (b"\x1f\x8b\x08", "GZIP Archive", {".gz", ".tgz"}),
    (b"{\\rtf", "RTF Document", {".rtf"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Legacy MS Office / MSI Compound File", {".doc", ".xls", ".ppt", ".msi", ".msg"}),
]

IOC_PATTERNS: List[Tuple[re.Pattern[bytes], str, int]] = [
    (re.compile(rb"(?i)powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|-w\s+hidden|-nop)"), "Encoded/hidden PowerShell execution pattern", 25),
    (re.compile(rb"(?i)\b(?:invoke-expression|iex\s*\(|downloadstring|webclient)\b"), "Dynamic remote payload download/eval pattern", 22),
    (re.compile(rb"(?i)\b(?:wscript\.shell|shell\.application|createobject\s*\(|adodb\.stream)\b"), "Windows scripting host COM object abuse pattern", 22),
    (re.compile(rb"(?i)\b(?:cmd\.exe|certutil\s+-decode|bitsadmin|mshta\s+http)\b"), "Living-off-the-land binary (LOLBin) command indicator", 20),
    (re.compile(rb"(?i)\b(?:autoopen|auto_open|workbook_open|document_open)\b"), "Office macro auto-execution trigger", 20),
    (re.compile(rb"(?i)\b(?:eval\s*\(|fromcharcode|atob\s*\(|unescape\s*\()"), "Obfuscated script evaluation routine", 14),
    (re.compile(rb"(?i)\b(?:virtualalloc|writeprocessmemory|createremotethread|ntunmapviewofsection)\b"), "Process injection Windows API string", 24),
    (re.compile(rb"(?i)\b(?:mimikatz|keylogger|ransom|bitcoin|wallet\.dat|cryptolocker)\b"), "Suspicious malware/ransomware terminology", 18),
]

EMBEDDED_URL_RE = re.compile(rb"https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{6,120}")


def calculate_shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = -sum((count / total) * math.log2(count / total) for count in counts.values())
    return round(entropy, 3)


def detect_magic_type(data: bytes) -> Tuple[str, set[str]]:
    """Identify file signature from leading magic bytes."""
    for signature, label, valid_exts in MAGIC_SIGNATURES:
        if data.startswith(signature):
            return label, valid_exts
    if b"\x00" not in data[:4096]:
        return "Plain Text / Script", set()
    return "Unknown Binary", set()


def _has_double_extension(filename: str) -> bool:
    parts = [p.lower() for p in filename.split(".") if p]
    if len(parts) < 3:
        return False
    final_ext = "." + parts[-1]
    prior_ext = "." + parts[-2]
    return final_ext in HIGH_RISK_EXTENSIONS and prior_ext in (
        BENIGN_DOCUMENT_EXTENSIONS | {".doc", ".xls", ".ppt"}
    )


def analyze_file_bytes(filename: str, data: bytes) -> Dict[str, Any]:
    """
    Perform non-executing static analysis on uploaded file bytes.
    Computes hashes, magic-byte verification, entropy, and static IOC indicators.
    """
    safe_name = os.path.basename(filename or "unknown")
    _, ext = os.path.splitext(safe_name)
    ext = ext.lower() or "(none)"
    size_bytes = len(data)

    sha256 = hashlib.sha256(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    entropy = calculate_shannon_entropy(data)

    detected_type, expected_exts = detect_magic_type(data)
    extension_mismatch = bool(expected_exts and ext != "(none)" and ext not in expected_exts)

    score = 0
    signals: List[str] = []
    signal_details: List[Dict[str, Any]] = []

    def add_signal(message: str, weight: int, category: str) -> None:
        nonlocal score
        score += weight
        signals.append(message)
        signal_details.append({"feature": message, "weight": weight, "category": category})

    if _has_double_extension(safe_name):
        add_signal(
            f"Double extension detected in filename '{safe_name}' (masquerading technique).",
            32,
            "Filename",
        )

    if ext in HIGH_RISK_EXTENSIONS:
        add_signal(
            f"Executable or active script file extension ({ext}) carries high execution risk.",
            30,
            "Extension",
        )
    elif ext in MEDIUM_RISK_EXTENSIONS:
        add_signal(
            f"Macro-enabled, archive, or script-capable extension ({ext}) requires caution.",
            12,
            "Extension",
        )

    if extension_mismatch:
        add_signal(
            f"File signature mismatch: extension is '{ext}' but magic bytes match {detected_type}.",
            35,
            "Signature",
        )
    elif detected_type in {"Windows PE Executable (MZ)", "Linux ELF Binary"} and ext not in HIGH_RISK_EXTENSIONS:
        add_signal(
            f"Binary executable header ({detected_type}) found inside non-executable file.",
            35,
            "Signature",
        )

    if size_bytes == 0:
        add_signal("File is empty (0 bytes).", 5, "Structure")
    elif entropy >= 7.35 and ext not in {".zip", ".gz", ".rar", ".7z", ".png", ".jpg", ".jpeg", ".webp", ".docx", ".xlsx", ".pptx"}:
        add_signal(
            f"High Shannon entropy ({entropy:.2f}/8.0) indicates possible packing, encryption, or obfuscation.",
            22,
            "Entropy",
        )
    elif entropy >= 7.65:
        add_signal(
            f"Very high Shannon entropy ({entropy:.2f}/8.0) observed in file payload.",
            10,
            "Entropy",
        )

    ioc_matches: List[str] = []
    # Scan up to first 2 MB for static string IOCs to keep request fast
    sample_slice = data[: 2 * 1024 * 1024]
    for pattern, description, weight in IOC_PATTERNS:
        if pattern.search(sample_slice):
            add_signal(description, weight, "Static IOC")
            ioc_matches.append(description)

    raw_urls = EMBEDDED_URL_RE.findall(sample_slice)
    embedded_urls = sorted({u.decode("utf-8", errors="ignore") for u in raw_urls})[:8]
    if len(embedded_urls) >= 3 and ext in HIGH_RISK_EXTENSIONS | MEDIUM_RISK_EXTENSIONS:
        add_signal(
            f"Contains {len(embedded_urls)} embedded network URLs inside an active/script file.",
            10,
            "Network IOC",
        )

    score = max(0, min(100, score))

    if score >= 60:
        label = "High Risk"
        recommendation = "Do NOT execute or open this file. Quarantine it and verify its origin with an isolated sandbox."
    elif score >= 30:
        label = "Suspicious"
        recommendation = "Treat with caution. Verify the sender and inspect file contents in a safe environment before opening."
    else:
        label = "Low Risk"
        recommendation = "No major static malware indicators detected. Continue following standard security hygiene."

    return {
        "filename": safe_name,
        "extension": ext,
        "size_bytes": size_bytes,
        "sha256": sha256,
        "sha1": sha1,
        "md5": md5,
        "entropy": entropy,
        "detected_type": detected_type,
        "extension_mismatch": extension_mismatch,
        "embedded_urls": embedded_urls,
        "ioc_matches": ioc_matches,
        "score": score,
        "label": label,
        "signals": signals,
        "signal_details": signal_details,
        "recommendation": recommendation,
        "scanner_note": (
            "Static non-executing analysis (SHA-256/MD5/SHA-1 hashing, magic-byte inspection, "
            "Shannon entropy, and string IOC matching). No uploaded file is ever executed or stored on disk."
        ),
    }
