"""Header-based phishing signals.

Looks at authentication results (SPF/DKIM/DMARC), address mismatches, and
display-name spoofing. All checks are static -- they read the headers that
the receiving mail server already stamped, no live DNS lookups required.
"""

from __future__ import annotations

import re
from typing import List

from .findings import Finding
from .parser import ParsedEmail, _domain_of

_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_DOMAIN_IN_TEXT_RE = re.compile(r"([a-z0-9-]+\.)+[a-z]{2,}", re.IGNORECASE)


def _parse_auth_results(lines: List[str]) -> dict:
    """Return the most meaningful result seen per mechanism."""
    # Preference order so a later 'pass' doesn't hide an earlier 'fail'.
    priority = {"fail": 3, "softfail": 2, "none": 1, "neutral": 1,
                "permerror": 2, "temperror": 1, "pass": 0}
    best: dict = {}
    for line in lines:
        for mech, result in _AUTH_RE.findall(line):
            mech = mech.lower()
            result = result.lower()
            if mech not in best or priority.get(result, 0) > priority.get(best[mech], 0):
                best[mech] = result
    return best


def analyze_headers(email: ParsedEmail) -> List[Finding]:
    findings: List[Finding] = []

    auth = _parse_auth_results(email.authentication_results)

    # --- SPF / DKIM / DMARC ---
    if not auth:
        findings.append(Finding(
            "header", "auth_missing",
            "No Authentication-Results header present",
            "The receiving server did not stamp SPF/DKIM/DMARC results, or they "
            "were stripped. Authenticity cannot be confirmed from the headers.",
            "low", 8,
        ))
    else:
        for mech, weight in (("spf", 12), ("dkim", 12), ("dmarc", 18)):
            result = auth.get(mech)
            if result is None:
                continue
            if result in ("fail", "softfail", "permerror"):
                sev = "high" if mech == "dmarc" else "medium"
                findings.append(Finding(
                    "header", f"{mech}_fail",
                    f"{mech.upper()} did not pass ({result})",
                    f"Authentication-Results reported {mech}={result}, a common sign "
                    f"the sender address is forged.",
                    sev, weight,
                ))
            elif result in ("none", "neutral"):
                findings.append(Finding(
                    "header", f"{mech}_none",
                    f"{mech.upper()} has no result ({result})",
                    f"Authentication-Results reported {mech}={result}; the domain "
                    f"publishes no usable policy for this check.",
                    "low", max(4, weight // 3),
                ))

    # --- From vs Return-Path (envelope) mismatch ---
    fdom = email.from_domain
    rdom = email.return_path_domain
    if fdom and rdom and fdom != rdom:
        findings.append(Finding(
            "header", "return_path_mismatch",
            "From domain differs from Return-Path (envelope) domain",
            f"Header From is @{fdom} but the envelope Return-Path is @{rdom}. "
            f"Legitimate bulk mail can do this, but it is also a classic spoofing tell.",
            "medium", 14,
        ))

    # --- From vs Reply-To mismatch ---
    repdom = email.reply_to_domain
    if fdom and repdom and fdom != repdom:
        findings.append(Finding(
            "header", "reply_to_mismatch",
            "Reply-To domain differs from From domain",
            f"Replies would go to @{repdom} instead of @{fdom}. Attackers use this "
            f"to capture responses while spoofing a trusted sender.",
            "medium", 16,
        ))

    # --- Display-name spoofing ---
    display = (email.from_display or "").strip()
    if display:
        # Display name that itself contains an email address different from the real one.
        m = re.search(r"[\w.+-]+@([\w.-]+\.[a-z]{2,})", display, re.IGNORECASE)
        if m:
            disp_dom = m.group(1).lower()
            if fdom and disp_dom != fdom:
                findings.append(Finding(
                    "header", "display_name_email_spoof",
                    "Display name shows a different email address than the real sender",
                    f"The From display name contains '{m.group(0)}' but mail actually "
                    f"comes from @{fdom}.",
                    "high", 20,
                ))
        else:
            # Display name claims a domain/brand it doesn't actually send from.
            for dm in _DOMAIN_IN_TEXT_RE.finditer(display):
                claimed = dm.group(0).lower()
                if fdom and claimed not in fdom and fdom not in claimed:
                    findings.append(Finding(
                        "header", "display_name_domain_spoof",
                        "Display name references a domain the sender doesn't use",
                        f"Display name mentions '{claimed}' but the real sending "
                        f"domain is @{fdom}.",
                        "medium", 12,
                    ))
                    break

    # --- Missing From entirely ---
    if not email.from_addr:
        findings.append(Finding(
            "header", "from_missing",
            "No parseable From address",
            "The message lacks a usable From address, which is abnormal for "
            "legitimate mail.",
            "medium", 12,
        ))

    return findings
