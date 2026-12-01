"""Human-readable console report and JSON output."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from .ai import AIResult
from .findings import SEVERITY_RANK, Finding
from .parser import ParsedEmail
from .scoring import Verdict

_RESET = "\033[0m"
_COLORS = {
    "MALICIOUS": "\033[1;37;41m",   # white on red
    "SUSPICIOUS": "\033[1;30;43m",  # black on yellow
    "BENIGN": "\033[1;37;42m",      # white on green
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[90m",
    "dim": "\033[90m",
    "bold": "\033[1m",
}


def _enable_windows_ansi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass


class _Painter:
    def __init__(self, enabled: bool):
        self.enabled = enabled
        if enabled:
            _enable_windows_ansi()

    def __call__(self, text: str, style: str) -> str:
        if not self.enabled:
            return text
        code = _COLORS.get(style, "")
        return f"{code}{text}{_RESET}" if code else text


def _severity_marker(sev: str) -> str:
    return {
        "critical": "[CRIT]",
        "high": "[HIGH]",
        "medium": "[MED ]",
        "low": "[LOW ]",
        "info": "[INFO]",
    }.get(sev, "[    ]")


def print_report(email: ParsedEmail, findings: List[Finding], ai: AIResult,
                 verdict: Verdict, config: dict) -> None:
    paint = _Painter(bool(config.get("output", {}).get("color", True)))
    line = "=" * 70

    print()
    print(line)
    print(paint("  PhishLab triage report", "bold"))
    print(line)
    print(f"  File     : {email.source_path}")
    print(f"  From     : {email.from_display} <{email.from_addr}>")
    if email.reply_to and email.reply_to_domain != email.from_domain:
        print(f"  Reply-To : {email.reply_to}")
    print(f"  Subject  : {email.subject}")
    print(f"  Links    : {sum(1 for f in findings)} findings across "
          f"{len(email.attachments)} attachment(s)")
    print()

    # Verdict banner
    banner = f"  VERDICT: {verdict.label}  (risk {verdict.final_risk}/100)  "
    print(paint(banner, verdict.label))
    sub = f"    rule risk {verdict.rule_risk}/100"
    sub += f" | AI risk {verdict.ai_risk}/100" if verdict.ai_used else " | AI: skipped"
    print(paint(sub, "dim"))
    print()

    # Findings grouped by category, severity-sorted
    scored = [f for f in findings if f.severity != "info" or f.score > 0 or f.category == "ai"]
    if scored:
        print(paint("  Findings", "bold"))
        for f in sorted(scored, key=lambda x: SEVERITY_RANK.get(x.severity, 0),
                        reverse=True):
            marker = paint(_severity_marker(f.severity), f.severity)
            pts = f" (+{f.score})" if f.score else ""
            print(f"  {marker} {f.title}{paint(pts, 'dim')}")
            if f.detail:
                print(paint(f"         {f.detail}", "dim"))
        print()
    else:
        print(paint("  No rule-based red flags detected.", "dim"))
        print()

    # AI section
    print(paint("  AI assessment", "bold"))
    if ai.available:
        print(f"    model   : {ai.model}")
        print(f"    verdict : {ai.verdict or 'n/a'}  (risk {ai.risk_score}/100)")
        if ai.reasoning:
            print(f"    reason  : {ai.reasoning}")
    else:
        print(paint(f"    skipped : {ai.error or 'AI unavailable'}", "dim"))
    print()

    # Why
    if verdict.top_reasons:
        print(paint("  Why this verdict", "bold"))
        for reason in verdict.top_reasons:
            print(f"    - {reason}")
        print()

    print(line)


def write_json(email: ParsedEmail, findings: List[Finding], ai: AIResult,
               verdict: Verdict, config: dict) -> Path:
    out_dir = Path(config.get("output", {}).get("dir", "output"))
    out_dir.mkdir(parents=True, exist_ok=True)

    stem = Path(email.source_path).stem
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out_path = out_dir / f"{stem}.{ts}.json"

    data = {
        "source": email.source_path,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "verdict": {
            "label": verdict.label,
            "final_risk": verdict.final_risk,
            "rule_risk": verdict.rule_risk,
            "ai_risk": verdict.ai_risk,
            "ai_used": verdict.ai_used,
            "top_reasons": verdict.top_reasons,
        },
        "email": {
            "from_display": email.from_display,
            "from_addr": email.from_addr,
            "from_domain": email.from_domain,
            "reply_to": email.reply_to,
            "return_path": email.return_path,
            "subject": email.subject,
            "to": email.to,
            "date": email.date,
            "message_id": email.message_id,
            "authentication_results": email.authentication_results,
            "attachments": [
                {
                    "filename": a.filename,
                    "content_type": a.content_type,
                    "size": a.size,
                    "sha256": a.sha256,
                    "md5": a.md5,
                }
                for a in email.attachments
            ],
        },
        "findings": [f.to_dict() for f in findings],
        "ai": {
            "available": ai.available,
            "model": ai.model,
            "verdict": ai.verdict,
            "risk_score": ai.risk_score,
            "red_flags": ai.red_flags,
            "reasoning": ai.reasoning,
            "error": ai.error,
        },
    }

    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    return out_path
