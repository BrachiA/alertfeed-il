"""Read an alert (PDF or text) and pull out its metadata and sections."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

MAX_PDF_BYTES = 25 * 1024 * 1024

SECTION_HEADERS = {
    "summary": ["תקציר", "summary"],
    "details": ["פרטים", "details"],
    "mitigation": ["דרכי התמודדות", "המלצות", "mitigation", "recommendations"],
    "indicators": ["אינדיקטורים", "מזהים", "indicators", "iocs", "ioc"],
}

_TLP = re.compile(r"TLP\s*[:|]?\s*(CLEAR|WHITE|GREEN|AMBER\+STRICT|AMBER|RED)|(CLEAR|WHITE|GREEN|AMBER\+STRICT|AMBER|RED)\s*\|?\s*TLP", re.IGNORECASE)
_DATE = re.compile(r"\b(\d{1,2})[/.](\d{1,2})[/.](\d{4})\b")
_ALERT_ID = re.compile(r"ALERT-CERT-IL-([A-Z])-(\d{3,5})", re.IGNORECASE)
_ALERT_ID_HE = re.compile(r"(?:מספר|מס['׳])\s*(?:התרעה|סימוכין)?\s*[:\-]?\s*(\d{3,5})\b")


@dataclass
class Alert:
    alert_id: str = ""
    title: str = ""
    published: date | None = None
    tlp: str = "UNKNOWN"
    sections: dict[str, str] = field(default_factory=dict)
    text: str = ""
    source: str = ""

    @property
    def shareable_publicly(self) -> bool:
        return self.tlp in ("CLEAR", "WHITE")


class AlertReadError(Exception):
    pass


def read_pdf_text(path: Path) -> str:
    data = path.read_bytes()
    if len(data) > MAX_PDF_BYTES:
        raise AlertReadError(f"{path.name}: file is larger than {MAX_PDF_BYTES // (1024 * 1024)} MB")
    if not data.startswith(b"%PDF"):
        raise AlertReadError(f"{path.name}: not a PDF file")
    from io import BytesIO

    from pypdf import PdfReader

    try:
        reader = PdfReader(BytesIO(data))
        return "\n".join((page.extract_text() or "") for page in reader.pages)
    except Exception as exc:  # pypdf raises many types on malformed input
        raise AlertReadError(f"{path.name}: could not read PDF ({exc.__class__.__name__})") from exc


def parse_alert_text(text: str, source: str = "") -> Alert:
    alert = Alert(text=text, source=source)

    m = _TLP.search(text)
    if m:
        level = (m.group(1) or m.group(2)).upper()
        alert.tlp = "CLEAR" if level == "WHITE" else level

    for dm in _DATE.finditer(text):
        day, month, year = (int(x) for x in dm.groups())
        try:
            alert.published = date(year, month, day)
            break
        except ValueError:
            continue

    m = _ALERT_ID.search(text)
    hm = _ALERT_ID_HE.search(text)
    if m:
        alert.alert_id = f"{m.group(1).upper()}-{m.group(2)}"
    elif source and re.search(r"ALERT-CERT-IL-[A-Z]-\d{3,5}", source, re.IGNORECASE):
        sm = re.search(r"ALERT-CERT-IL-([A-Z])-(\d{3,5})", source, re.IGNORECASE)
        if sm:
            alert.alert_id = f"{sm.group(1).upper()}-{sm.group(2)}"
    elif hm:
        alert.alert_id = hm.group(1)

    alert.sections = split_sections(text)
    alert.title = guess_title(text)
    return alert


def split_sections(text: str) -> dict[str, str]:
    lines = text.splitlines()
    sections: dict[str, list[str]] = {}
    current = None
    for line in lines:
        stripped = line.strip().strip("[]:").strip().lower()
        found = None
        for key, names in SECTION_HEADERS.items():
            if any(stripped == n.lower() or stripped.startswith(n.lower() + ":") for n in names):
                found = key
                break
        if found:
            current = found
            sections.setdefault(current, [])
            continue
        if current:
            sections[current].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}


def guess_title(text: str) -> str:
    skip = re.compile(r"TLP|מערך הסייבר|אגף|ALERT-CERT|^\s*\d|@|תאריך", re.IGNORECASE)
    for line in text.splitlines():
        line = line.strip()
        if 8 <= len(line) <= 160 and not skip.search(line):
            return line
    return ""


def load_alert(path: Path) -> Alert:
    if path.suffix.lower() == ".pdf":
        text = read_pdf_text(path)
    else:
        text = path.read_text(encoding="utf-8")
    return parse_alert_text(text, source=path.name)
