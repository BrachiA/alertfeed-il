"""Extract indicators of compromise (IOCs) from alert text."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from .refang import refang

# Words that look like domains but are file names.
FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jar", "msi", "scr", "lnk",
    "doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "txt", "rtf", "zip",
    "rar", "7z", "iso", "img", "apk", "png", "jpg", "jpeg", "gif", "html", "htm",
    "php", "aspx", "asp", "py", "sh", "log", "csv", "json", "xml", "tmp", "dat", "bin",
}

# Domains that belong to the publisher or appear as references, not as threats.
DEFAULT_ALLOWLIST = {
    "gov.il", "cyber.gov.il", "www.gov.il", "mitre.org", "attack.mitre.org",
    "cve.org", "nvd.nist.gov", "microsoft.com", "github.com", "virustotal.com",
}

# Networks that are never useful as threat indicators.
_EXCLUDED_NETWORKS = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
        "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    )
]

COMMON_TLDS = {
    "com", "net", "org", "info", "biz", "io", "co", "il", "ru", "cn", "ir", "xyz", "top",
    "online", "site", "app", "dev", "me", "us", "uk", "de", "fr", "nl", "tk", "ml", "ga",
    "cf", "gq", "su", "club", "shop", "live", "link", "pw", "cc", "tv", "ws", "store",
    "cloud", "tech", "space", "website", "icu", "vip", "work", "example", "test",
}

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\u0590-\u05ff]+", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}\b")
_DOMAIN = re.compile(
    r"(?<![A-Za-z0-9_@/.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9_-])"
)
_HASH = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}


@dataclass(frozen=True)
class IOC:
    type: str  # ipv4, ipv6, url, domain, email, md5, sha1, sha256, cve
    value: str
    note: str = ""


@dataclass
class ExtractionResult:
    iocs: list[IOC] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def by_type(self, ioc_type: str) -> list[str]:
        return [i.value for i in self.iocs if i.type == ioc_type]


def _ip_is_useful(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not any(ip in net for net in _EXCLUDED_NETWORKS if net.version == ip.version)


def _registered_suffix_allowed(domain: str, allowlist: set[str]) -> bool:
    domain = domain.lower()
    return any(domain == a or domain.endswith("." + a) for a in allowlist)


def fix_reversed_domain(domain: str) -> tuple[str, bool]:
    """Hebrew (right-to-left) PDFs often come out of text extraction with the
    labels of a domain in reverse order: "com.example.www" instead of
    "www.example.com". Detect that and put the labels back.
    """
    labels = domain.lower().split(".")
    if len(labels) < 2:
        return domain, False
    first, last = labels[0], labels[-1]
    looks_reversed = first in COMMON_TLDS and (last == "www" or last not in COMMON_TLDS)
    # "co.il" style second level domains reversed: "il.co.example"
    if labels[:2] == ["il", "co"] or labels[:2] == ["il", "org"] or labels[:2] == ["il", "gov"]:
        looks_reversed = True
    if looks_reversed:
        return ".".join(reversed(labels)), True
    return domain, False


def extract_iocs(text: str, allowlist: set[str] | None = None) -> ExtractionResult:
    """Find indicators in free text (Hebrew or English)."""
    allowlist = DEFAULT_ALLOWLIST if allowlist is None else allowlist
    text = refang(text)
    result = ExtractionResult()
    seen: set[tuple[str, str]] = set()

    def add(ioc_type: str, value: str, note: str = "") -> None:
        key = (ioc_type, value.lower() if ioc_type not in ("md5", "sha1", "sha256") else value.lower())
        if key in seen:
            return
        seen.add(key)
        result.iocs.append(IOC(ioc_type, value, note))

    consumed_spans: list[tuple[int, int]] = []

    for m in _URL.finditer(text):
        url = m.group(0).rstrip(".,;:)]}")
        host = re.sub(r"^[a-z]+://", "", url, flags=re.IGNORECASE).split("/")[0].split(":")[0]
        if host and _registered_suffix_allowed(host, allowlist):
            continue
        add("url", url)
        consumed_spans.append(m.span())

    for m in _EMAIL.finditer(text):
        email = m.group(0)
        if _registered_suffix_allowed(email.split("@", 1)[1], allowlist):
            continue
        add("email", email)
        consumed_spans.append(m.span())

    def inside_consumed(span: tuple[int, int]) -> bool:
        return any(s <= span[0] and span[1] <= e for s, e in consumed_spans)

    for m in _IPV4.finditer(text):
        if _ip_is_useful(m.group(0)):
            add("ipv4", m.group(0))

    for m in _IPV6.finditer(text):
        candidate = m.group(0)
        if candidate.count(":") >= 2 and any(c.isalnum() for c in candidate):
            try:
                ip = ipaddress.IPv6Address(candidate)
            except ValueError:
                continue
            if _ip_is_useful(str(ip)):
                add("ipv6", str(ip))

    reversed_found = False
    for m in _DOMAIN.finditer(text):
        if inside_consumed(m.span()):
            continue
        domain = m.group(0).strip(".")
        tld = domain.split(".")[-1]
        if any(c.isupper() for c in tld):
            # "ASP.NET", "System.IO": code names, not domains. Alerts write real domains in lower case.
            continue
        if tld.lower() in FILE_EXTENSIONS:
            continue
        if re.fullmatch(r"[\d.]+", domain):
            continue
        fixed, was_reversed = fix_reversed_domain(domain)
        if was_reversed:
            reversed_found = True
        if fixed.split(".")[-1].lower() not in COMMON_TLDS and not was_reversed:
            # Unknown TLD: keep, but say so, since it may be a typo or a code name.
            note = "unknown TLD"
        else:
            note = "label order fixed (RTL extraction)" if was_reversed else ""
        if _registered_suffix_allowed(fixed, allowlist):
            continue
        add("domain", fixed.lower(), note)

    for m in _HASH.finditer(text):
        value = m.group(0).lower()
        if len(set(value)) < 4:  # 000000... or ffff... padding
            continue
        add(HASH_TYPES[len(value)], value)

    for m in _CVE.finditer(text):
        add("cve", m.group(0).upper())

    if reversed_found:
        result.warnings.append(
            "Some domains were extracted in reverse label order (common in Hebrew PDFs) and were fixed. "
            "IP addresses in the same document may also be affected: verify them against the original."
        )
    return result
