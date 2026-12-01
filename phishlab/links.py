"""URL extraction and link-based phishing signals.

Pulls URLs from both the plain-text and HTML bodies, then flags the usual
link tricks: raw-IP hosts, URL shorteners, punycode/IDN homographs,
credentials embedded in the URL, brand lookalikes, and -- the big one --
anchor text that disagrees with where the link actually points.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

import tldextract
from bs4 import BeautifulSoup

from .findings import Finding
from .parser import ParsedEmail

# Use the bundled public-suffix snapshot only -> no network call at runtime.
_extract = tldextract.TLDExtract(suffix_list_urls=())

_URL_RE = re.compile(r"""https?://[^\s"'<>)\]}]+""", re.IGNORECASE)
_IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "bl.ink", "tiny.cc",
    "lnkd.in", "trib.al", "soo.gd", "clck.ru", "s.id",
}

# brand token -> set of legitimate registered domains
BRANDS = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "office365.com", "outlook.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk"},
    "google": {"google.com", "gmail.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dropbox": {"dropbox.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
}


@dataclass
class Link:
    url: str
    host: str
    registered_domain: str
    anchor_text: str = ""


def _registered_domain(host: str) -> str:
    ext = _extract(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return host.lower()


def _host_of(url: str) -> str:
    m = re.match(r"https?://([^/\\?#]+)", url, re.IGNORECASE)
    if not m:
        return ""
    host = m.group(1)
    # strip credentials and port
    if "@" in host:
        host = host.split("@")[-1]
    host = host.split(":")[0]
    return host.lower()


def _looks_like_domain(text: str) -> Optional[str]:
    text = text.strip()
    m = re.search(r"(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)", text, re.IGNORECASE)
    if m:
        return m.group(1).lower()
    return None


def extract_links(email: ParsedEmail) -> List[Link]:
    links: List[Link] = []
    seen: set = set()

    def add(url: str, anchor: str = "") -> None:
        url = url.strip().rstrip(".,);]")
        if not url or not url.lower().startswith(("http://", "https://")):
            return
        key = (url, anchor)
        if key in seen:
            return
        seen.add(key)
        host = _host_of(url)
        links.append(Link(url=url, host=host,
                           registered_domain=_registered_domain(host),
                           anchor_text=anchor.strip()))

    # From HTML anchors (captures anchor text for mismatch detection).
    if email.body_html:
        soup = BeautifulSoup(email.body_html, "html.parser")
        for a in soup.find_all("a", href=True):
            add(a["href"], a.get_text(" ", strip=True))
        # URLs that appear as raw text inside HTML too.
        for url in _URL_RE.findall(soup.get_text(" ", strip=True)):
            add(url)

    # From plain text.
    if email.body_text:
        for url in _URL_RE.findall(email.body_text):
            add(url)

    return links


def analyze_links(email: ParsedEmail) -> Tuple[List[Finding], List[Link]]:
    links = extract_links(email)
    findings: List[Finding] = []

    if not links:
        return findings, links

    for link in links:
        host = link.host
        rdom = link.registered_domain

        # Raw IP address as host.
        if _IP_HOST_RE.match(host):
            findings.append(Finding(
                "link", "ip_url",
                "Link points to a raw IP address",
                f"{link.url} uses the bare IP {host} instead of a domain name.",
                "high", 18,
            ))

        # Credentials embedded in URL (user:pass@ or user@host trick).
        if re.match(r"https?://[^/\s]*@", link.url, re.IGNORECASE):
            findings.append(Finding(
                "link", "url_credentials",
                "Link embeds credentials / uses an '@' host trick",
                f"{link.url} contains '@' before the host, which can hide the real "
                f"destination from a quick glance.",
                "high", 18,
            ))

        # Punycode / IDN homograph.
        if "xn--" in host:
            findings.append(Finding(
                "link", "punycode",
                "Link uses a punycode (internationalized) domain",
                f"{host} is an IDN/punycode domain, often used to imitate a real "
                f"brand with lookalike characters.",
                "medium", 14,
            ))

        # URL shortener.
        if rdom in SHORTENERS:
            findings.append(Finding(
                "link", "shortener",
                "Link uses a URL shortener",
                f"{link.url} hides its true destination behind {rdom}.",
                "medium", 12,
            ))

        # Excessive subdomain depth (brand-stuffing).
        if host.count(".") >= 4:
            findings.append(Finding(
                "link", "deep_subdomain",
                "Link host has an unusually deep subdomain chain",
                f"{host} stacks many subdomains, a trick to push a trusted-looking "
                f"name to the left while the real domain is {rdom}.",
                "low", 8,
            ))

        # Brand lookalike: a brand token appears in the host but the registered
        # domain is not one the brand actually owns.
        host_tokens = re.split(r"[.-]", host)
        for brand, legit in BRANDS.items():
            if brand in host_tokens and rdom not in legit:
                findings.append(Finding(
                    "link", "brand_lookalike",
                    f"Link impersonates '{brand}' on a non-official domain",
                    f"The host {host} contains '{brand}' but the real registered "
                    f"domain is {rdom}, not {' / '.join(sorted(legit))}.",
                    "high", 20,
                ))
                break

        # Anchor text vs destination mismatch (classic phishing).
        if link.anchor_text:
            claimed = _looks_like_domain(link.anchor_text)
            if claimed:
                claimed_rdom = _registered_domain(claimed)
                if claimed_rdom and rdom and claimed_rdom != rdom:
                    findings.append(Finding(
                        "link", "anchor_mismatch",
                        "Link text shows one site but points to another",
                        f"The link reads '{link.anchor_text}' (looks like "
                        f"{claimed_rdom}) but actually goes to {rdom} "
                        f"({link.url}).",
                        "critical", 28,
                    ))

    # http (not https) login-ish links.
    for link in links:
        if link.url.lower().startswith("http://") and re.search(
            r"login|signin|verify|account|secure|update|bank|pay",
            link.url, re.IGNORECASE,
        ):
            findings.append(Finding(
                "link", "insecure_login_link",
                "Sensitive-looking link served over plain HTTP",
                f"{link.url} asks for an action over unencrypted HTTP.",
                "medium", 12,
            ))
            break

    return findings, links
