"""Shared finding type used by every analyzer."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Dict

# Severity -> default visual rank. Score is assigned per finding by analyzers.
SEVERITY_RANK = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass
class Finding:
    category: str      # header | link | attachment | body | ai
    id: str            # short stable identifier
    title: str         # one-line human summary
    detail: str        # supporting evidence
    severity: str      # info | low | medium | high | critical
    score: int         # points contributed to the rule-based risk

    def to_dict(self) -> Dict:
        return asdict(self)
