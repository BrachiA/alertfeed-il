"""Download alert PDFs from gov.il.

Safety rules:
- Only the official gov.il alert address pattern is downloaded.
- The tool never visits any indicator found inside an alert.
- Downloads are size-capped and must be real PDF files.
"""

from __future__ import annotations

from pathlib import Path

from .document import MAX_PDF_BYTES

ALERT_URL = "https://www.gov.il/BlobFolder/reports/alert_{n}/he/ALERT-CERT-IL-{kind}-{n}.pdf"
USER_AGENT = "alertfeed-il/0.1 (+open source IOC converter)"


class FetchError(Exception):
    pass


def alert_url(number: int, kind: str = "W") -> str:
    if not (0 < number < 100000):
        raise FetchError("alert number out of range")
    if kind not in {"W", "M", "D"}:
        raise FetchError("alert kind must be one letter: W, M or D")
    return ALERT_URL.format(n=number, kind=kind)


def download_alert(number: int, out_dir: Path, kind: str = "W", session=None, timeout: float = 20.0) -> Path:
    import requests

    session = session or requests.Session()
    url = alert_url(number, kind)
    resp = session.get(url, headers={"User-Agent": USER_AGENT}, timeout=timeout, stream=True, allow_redirects=False)
    try:
        if resp.status_code != 200:
            raise FetchError(f"{url}: HTTP {resp.status_code}")
        chunks, size = [], 0
        for chunk in resp.iter_content(64 * 1024):
            size += len(chunk)
            if size > MAX_PDF_BYTES:
                raise FetchError(f"{url}: larger than {MAX_PDF_BYTES} bytes, stopped")
            chunks.append(chunk)
    finally:
        close = getattr(resp, "close", None)
        if close:
            close()
    data = b"".join(chunks)
    if not data.startswith(b"%PDF"):
        raise FetchError(f"{url}: response is not a PDF")
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"ALERT-CERT-IL-{kind}-{number}.pdf"
    path.write_bytes(data)
    return path
