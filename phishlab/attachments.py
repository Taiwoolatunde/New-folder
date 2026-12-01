"""Attachment-based phishing / malware-delivery signals.

Static only: inspects filenames, extensions and content types, computes
hashes, and optionally looks up the hash reputation on VirusTotal. No file
is ever opened, executed, or detonated.
"""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Dict, List

import requests

from .findings import Finding
from .parser import Attachment, ParsedEmail

# Directly executable / script types.
EXECUTABLE_EXT = {
    "exe", "scr", "com", "pif", "bat", "cmd", "msi", "msp", "cpl", "jar",
    "js", "jse", "vbs", "vbe", "wsf", "wsh", "ps1", "psm1", "hta", "lnk",
    "reg", "inf", "gadget", "application", "msc", "scf",
}
# Macro-enabled Office documents.
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "potm", "xlam", "ppam"}
# Containers that frequently wrap a payload.
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "iso", "img", "cab", "ace", "z"}
# Office docs that can carry macros/exploits but aren't macro-flagged by name.
OFFICE_EXT = {"doc", "xls", "ppt", "rtf", "docx", "xlsx", "pptx", "pub"}


def _extensions(filename: str) -> List[str]:
    name = PurePosixPath(filename.replace("\\", "/")).name
    parts = name.lower().split(".")
    return parts[1:] if len(parts) > 1 else []


def _vt_lookup(sha256: str, api_key: str, timeout: int = 20) -> Dict | None:
    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": api_key},
            timeout=timeout,
        )
    except requests.RequestException:
        return None
    if resp.status_code == 404:
        return {"found": False}
    if resp.status_code != 200:
        return None
    try:
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
    except (KeyError, ValueError):
        return None
    return {"found": True, "stats": stats}


def analyze_attachments(email: ParsedEmail, config: dict) -> List[Finding]:
    findings: List[Finding] = []
    vt_cfg = config.get("virustotal", {})
    vt_enabled = bool(vt_cfg.get("enabled")) and bool(vt_cfg.get("api_key"))

    for att in email.attachments:
        exts = _extensions(att.filename)
        last = exts[-1] if exts else ""

        # Double extension masquerade, e.g. invoice.pdf.exe
        if len(exts) >= 2 and last in (EXECUTABLE_EXT | MACRO_EXT):
            findings.append(Finding(
                "attachment", "double_extension",
                f"Attachment uses a deceptive double extension: {att.filename}",
                f"The visible '.{exts[-2]}' hides the real executable "
                f"'.{last}' extension.",
                "critical", 30,
            ))
        elif last in EXECUTABLE_EXT:
            findings.append(Finding(
                "attachment", "executable",
                f"Executable / script attachment: {att.filename}",
                f"'.{last}' files can run code directly and are rarely sent in "
                f"legitimate mail.",
                "critical", 28,
            ))
        elif last in MACRO_EXT:
            findings.append(Finding(
                "attachment", "macro_office",
                f"Macro-enabled Office document: {att.filename}",
                f"'.{last}' documents can carry auto-running macros, a common "
                f"malware delivery method.",
                "high", 20,
            ))
        elif last in ARCHIVE_EXT:
            findings.append(Finding(
                "attachment", "archive",
                f"Archive attachment: {att.filename}",
                f"'.{last}' archives are often used to smuggle executables past "
                f"filters. Contents can't be inspected statically here.",
                "medium", 12,
            ))
        elif last in OFFICE_EXT:
            findings.append(Finding(
                "attachment", "office_doc",
                f"Office document attachment: {att.filename}",
                f"'.{last}' documents can embed macros or exploit content; treat "
                f"unexpected ones with caution.",
                "low", 6,
            ))

        # Content-type vs extension disagreement (e.g. named .pdf but octet-stream).
        if last == "pdf" and att.content_type == "application/octet-stream":
            findings.append(Finding(
                "attachment", "type_mismatch",
                f"Attachment extension disagrees with its declared type: {att.filename}",
                f"Named like a PDF but sent as '{att.content_type}'.",
                "low", 6,
            ))

        # Optional VirusTotal hash reputation.
        if vt_enabled and att.sha256:
            vt = _vt_lookup(att.sha256, vt_cfg["api_key"])
            if vt is None:
                findings.append(Finding(
                    "attachment", "vt_error",
                    f"VirusTotal lookup failed for {att.filename}",
                    "Could not retrieve reputation (rate limit, network, or key).",
                    "info", 0,
                ))
            elif not vt.get("found"):
                findings.append(Finding(
                    "attachment", "vt_unknown",
                    f"Hash unknown to VirusTotal: {att.filename}",
                    f"sha256 {att.sha256[:16]}... has no VT record. Novel files are "
                    f"not necessarily safe.",
                    "info", 2,
                ))
            else:
                stats = vt.get("stats", {})
                malicious = int(stats.get("malicious", 0))
                suspicious = int(stats.get("suspicious", 0))
                if malicious or suspicious:
                    findings.append(Finding(
                        "attachment", "vt_detection",
                        f"VirusTotal flags {att.filename} "
                        f"({malicious} malicious / {suspicious} suspicious)",
                        f"sha256 {att.sha256[:16]}... is detected by "
                        f"{malicious + suspicious} engines.",
                        "critical", 40,
                    ))
                else:
                    findings.append(Finding(
                        "attachment", "vt_clean",
                        f"VirusTotal shows no detections for {att.filename}",
                        f"sha256 {att.sha256[:16]}... is known and currently clean.",
                        "info", 0,
                    ))

    return findings
