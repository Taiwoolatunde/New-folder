"""Combine rule-based findings with the AI assessment into one verdict."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from .ai import AIResult
from .findings import Finding


@dataclass
class Verdict:
    label: str                 # BENIGN | SUSPICIOUS | MALICIOUS
    final_risk: int            # 0-100
    rule_risk: int             # 0-100 from rule findings
    ai_risk: int               # 0-100 from the model (0 if unavailable)
    ai_used: bool
    top_reasons: List[str] = field(default_factory=list)


def _cap(value: int) -> int:
    return max(0, min(100, value))


def compute_verdict(findings: List[Finding], ai: AIResult, config: dict) -> Verdict:
    scoring = config.get("scoring", {})
    suspicious_t = int(scoring.get("suspicious_threshold", 35))
    malicious_t = int(scoring.get("malicious_threshold", 70))
    ai_weight = float(scoring.get("ai_weight", 0.4))

    rule_risk = _cap(sum(f.score for f in findings))

    if ai.available:
        ai_risk = _cap(ai.risk_score)
        final = round((1 - ai_weight) * rule_risk + ai_weight * ai_risk)
    else:
        ai_risk = 0
        final = rule_risk

    # Any single critical rule finding floors the risk into malicious territory,
    # so a confident AI "benign" can't wash out a clear technical red flag.
    if any(f.severity == "critical" and f.score > 0 for f in findings):
        final = max(final, malicious_t)

    final = _cap(final)

    if final >= malicious_t:
        label = "MALICIOUS"
    elif final >= suspicious_t:
        label = "SUSPICIOUS"
    else:
        label = "BENIGN"

    # Top reasons: highest-scoring rule findings first, then AI flags.
    ranked = sorted(
        [f for f in findings if f.score > 0],
        key=lambda f: f.score, reverse=True,
    )
    reasons = [f.title for f in ranked[:5]]
    if ai.available:
        for flag in ai.red_flags:
            if len(reasons) >= 7:
                break
            reasons.append(f"AI: {flag}")

    return Verdict(
        label=label,
        final_risk=final,
        rule_risk=rule_risk,
        ai_risk=ai_risk,
        ai_used=ai.available,
        top_reasons=reasons,
    )
