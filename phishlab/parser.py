"""Parse a raw .eml file into a structured object.

Uses only the Python standard library for parsing so it works offline.
"""

from __future__ import annotations

import email
import hashlib
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from pathlib import Path
from typing import Dict, List, Optional


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    md5: str


@dataclass
class ParsedEmail:
    source_path: str
    headers: Dict[str, str]
    subject: str
    from_display: str
    from_addr: str
    to: List[str]
    reply_to: str
    return_path: str
    date: str
    received: List[str]
    authentication_results: List[str]
    message_id: str
    body_text: str
    body_html: str
    attachments: List[Attachment] = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return _domain_of(self.from_addr)

    @property
    def reply_to_domain(self) -> str:
        return _domain_of(self.reply_to)

    @property
    def return_path_domain(self) -> str:
        return _domain_of(self.return_path)


def _domain_of(addr: str) -> str:
    if not addr:
        return ""
    _, email_addr = parseaddr(addr)
    if "@" in email_addr:
        return email_addr.split("@")[-1].strip().lower().strip(">").strip()
    return ""


def _get_all(msg: EmailMessage, name: str) -> List[str]:
    values = msg.get_all(name)
    return [str(v) for v in values] if values else []


def _extract_bodies(msg: EmailMessage) -> tuple[str, str]:
    """Return (plain_text, html) best-effort."""
    text_parts: List[str] = []
    html_parts: List[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = (part.get_content_disposition() or "").lower()
            if disp == "attachment":
                continue
            ctype = part.get_content_type()
            if ctype == "text/plain":
                text_parts.append(_safe_content(part))
            elif ctype == "text/html":
                html_parts.append(_safe_content(part))
    else:
        ctype = msg.get_content_type()
        content = _safe_content(msg)
        if ctype == "text/html":
            html_parts.append(content)
        else:
            text_parts.append(content)

    return ("\n".join(p for p in text_parts if p).strip(),
            "\n".join(p for p in html_parts if p).strip())


def _safe_content(part: EmailMessage) -> str:
    try:
        content = part.get_content()
        if isinstance(content, bytes):
            return content.decode("utf-8", errors="replace")
        return str(content)
    except Exception:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            return payload.decode("utf-8", errors="replace")
        return str(part.get_payload())


def _extract_attachments(msg: EmailMessage) -> List[Attachment]:
    attachments: List[Attachment] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        # Treat as attachment if explicitly marked, or if it has a filename
        # and is not obviously inline body text.
        is_attachment = disp == "attachment" or (
            filename and part.get_content_type() not in ("text/plain", "text/html")
        )
        if not is_attachment:
            continue
        try:
            data = part.get_payload(decode=True) or b""
        except Exception:
            data = b""
        attachments.append(
            Attachment(
                filename=filename or "(unnamed)",
                content_type=part.get_content_type(),
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest() if data else "",
                md5=hashlib.md5(data).hexdigest() if data else "",
            )
        )
    return attachments


def parse_eml(path: str | Path) -> ParsedEmail:
    path = Path(path)
    with path.open("rb") as fh:
        msg: EmailMessage = email.message_from_binary_file(fh, policy=policy.default)

    headers = {k: str(v) for k, v in msg.items()}

    to_pairs = getaddresses(_get_all(msg, "To"))
    to_list = [addr for _, addr in to_pairs if addr]

    from_display, from_addr = parseaddr(msg.get("From", ""))
    _, reply_to = parseaddr(msg.get("Reply-To", ""))
    return_path = msg.get("Return-Path", "")

    body_text, body_html = _extract_bodies(msg)

    return ParsedEmail(
        source_path=str(path),
        headers=headers,
        subject=str(msg.get("Subject", "")),
        from_display=from_display,
        from_addr=from_addr,
        to=to_list,
        reply_to=reply_to,
        return_path=return_path,
        date=str(msg.get("Date", "")),
        received=_get_all(msg, "Received"),
        authentication_results=(
            _get_all(msg, "Authentication-Results")
            + _get_all(msg, "ARC-Authentication-Results")
        ),
        message_id=str(msg.get("Message-ID", "")),
        body_text=body_text,
        body_html=body_html,
        attachments=_extract_attachments(msg),
    )
