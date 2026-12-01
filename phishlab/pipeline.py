"""End-to-end analysis pipeline for a single email."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import List

from . import ai as ai_mod
from . import attachments as att_mod
from . import headers as hdr_mod
from . import links as link_mod
from .ai import AIResult
from .findings import Finding
from .parser import ParsedEmail, parse_eml
from .scoring import Verdict, compute_verdict


@dataclass
class AnalysisResult:
    email: ParsedEmail
    findings: List[Finding]
    ai: AIResult
    verdict: Verdict


def analyze_email(path: str | Path, config: dict) -> AnalysisResult:
    email = parse_eml(path)

    findings: List[Finding] = []
    findings += hdr_mod.analyze_headers(email)
    link_findings, links = link_mod.analyze_links(email)
    findings += link_findings
    findings += att_mod.analyze_attachments(email, config)

    ai_result = ai_mod.run_ai_analysis(email, links, config)
    findings += ai_mod.ai_findings(ai_result)

    verdict = compute_verdict(findings, ai_result, config)

    return AnalysisResult(email=email, findings=findings, ai=ai_result,
                          verdict=verdict)
