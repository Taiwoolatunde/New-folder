#!/usr/bin/env python3
"""PhishLab - local phishing email triage.

Usage:
    python analyze.py samples\\phishing_example.eml
    python analyze.py samples\\                 # analyze every .eml in a folder
    python analyze.py mail.eml --no-ai          # rule-based only
    python analyze.py mail.eml --model llama3.1 # pick an Ollama model
    python analyze.py mail.eml --json-only      # suppress console report
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List

from phishlab.config import load_config
from phishlab.pipeline import analyze_email
from phishlab.report import print_report, write_json


def _collect_targets(path: Path) -> List[Path]:
    if path.is_dir():
        return sorted(path.glob("*.eml"))
    return [path]


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Analyze .eml files for phishing indicators (local, offline).",
    )
    parser.add_argument("target", help="an .eml file or a folder of .eml files")
    parser.add_argument("--no-ai", action="store_true",
                        help="skip the Ollama AI pass (rule-based only)")
    parser.add_argument("--model", help="Ollama model name (overrides config)")
    parser.add_argument("--config", help="path to a config.yaml")
    parser.add_argument("--json-only", action="store_true",
                        help="write JSON only, no console report")
    parser.add_argument("--no-color", action="store_true",
                        help="disable colored console output")
    args = parser.parse_args(argv)

    config = load_config(args.config)
    if args.no_ai:
        config["ai"]["enabled"] = False
    if args.model:
        config["ai"]["model"] = args.model
    if args.no_color:
        config["output"]["color"] = False

    target = Path(args.target)
    if not target.exists():
        print(f"error: path not found: {target}", file=sys.stderr)
        return 2

    targets = _collect_targets(target)
    if not targets:
        print(f"error: no .eml files found in {target}", file=sys.stderr)
        return 2

    worst_rank = {"BENIGN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
    worst = 0

    for eml in targets:
        try:
            result = analyze_email(eml, config)
        except Exception as exc:  # keep batch runs going
            print(f"error analyzing {eml}: {exc}", file=sys.stderr)
            worst = max(worst, 1)
            continue

        if not args.json_only:
            print_report(result.email, result.findings, result.ai,
                         result.verdict, config)
        out_path = write_json(result.email, result.findings, result.ai,
                              result.verdict, config)
        print(f"  JSON report -> {out_path}")
        worst = max(worst, worst_rank.get(result.verdict.label, 0))

    # Exit code reflects worst verdict: 0 benign, 1 suspicious, 2 malicious.
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
