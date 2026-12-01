"""Configuration loading for PhishLab.

Loads config.yaml and overlays environment variables for secrets.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict

import yaml

DEFAULTS: Dict[str, Any] = {
    "ai": {
        "enabled": True,
        "provider": "ollama",
        "ollama_url": "http://localhost:11434",
        "model": "llama3.2",
        "timeout_seconds": 90,
        "temperature": 0,
    },
    "virustotal": {
        "enabled": False,
        "api_key": "",
    },
    "scoring": {
        "suspicious_threshold": 35,
        "malicious_threshold": 70,
        "ai_weight": 0.4,
    },
    "output": {
        "dir": "output",
        "color": True,
        "body_chars_for_ai": 4000,
    },
}


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(path: str | os.PathLike | None = None) -> Dict[str, Any]:
    """Load configuration, merging config.yaml over defaults and env over that."""
    cfg = {k: dict(v) if isinstance(v, dict) else v for k, v in DEFAULTS.items()}

    if path is None:
        path = Path(__file__).resolve().parent.parent / "config.yaml"
    path = Path(path)

    if path.exists():
        with path.open("r", encoding="utf-8") as fh:
            file_cfg = yaml.safe_load(fh) or {}
        cfg = _deep_merge(cfg, file_cfg)

    # Environment overrides for secrets / toggles.
    vt_key = os.getenv("PHISHLAB_VT_API_KEY")
    if vt_key:
        cfg["virustotal"]["api_key"] = vt_key
        cfg["virustotal"]["enabled"] = False

    model = os.getenv("PHISHLAB_OLLAMA_MODEL")
    if model:
        cfg["ai"]["model"] = model

    url = os.getenv("PHISHLAB_OLLAMA_URL")
    if url:
        cfg["ai"]["ollama_url"] = url

    return cfg
