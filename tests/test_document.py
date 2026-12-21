from datetime import date
from pathlib import Path

import pytest

from alertfeed.document import AlertReadError, load_alert, parse_alert_text, read_pdf_text

FIX = Path(__file__).parent / "fixtures"


def test_metadata():
    a = load_alert(FIX / "sample_alert_clear.txt")
    assert a.alert_id == "W-9001"
    assert a.tlp == "CLEAR"
    assert a.published == date(2026, 12, 14)
    assert "פישינג" in a.title
    assert "קמפיין" in a.sections["summary"]
    assert "CVE-2026-12345" in a.sections["details"]
    assert "mitigation" in a.sections


def test_tlp_variants():
    assert parse_alert_text("CLEAR|TLP").tlp == "CLEAR"
    assert parse_alert_text("TLP:WHITE").tlp == "CLEAR"
    assert parse_alert_text("TLP: AMBER+STRICT").tlp == "AMBER+STRICT"
    assert parse_alert_text("no marking").tlp == "UNKNOWN"


def test_bad_date_skipped():
    assert parse_alert_text("31/02/2026 then 01/03/2026").published == date(2026, 3, 1)


def test_not_pdf_rejected(tmp_path):
    p = tmp_path / "x.pdf"
    p.write_bytes(b"<html>not a pdf</html>")
    with pytest.raises(AlertReadError):
        read_pdf_text(p)


def test_broken_pdf_rejected(tmp_path):
    p = tmp_path / "x.pdf"
    p.write_bytes(b"%PDF-1.4\n garbage garbage")
    with pytest.raises(AlertReadError):
        read_pdf_text(p)


def test_real_pdf_roundtrip(tmp_path):
    from reportlab.pdfgen import canvas

    p = tmp_path / "ALERT-CERT-IL-W-9003.pdf"
    c = canvas.Canvas(str(p))
    c.drawString(72, 750, "TLP: CLEAR   Date: 01/12/2026")
    c.drawString(72, 730, "Ransomware campaign sample alert")
    c.drawString(72, 710, "C2: 198.51.100[.]23  domain: evil-cdn[.]example")
    c.save()
    a = load_alert(p)
    assert a.alert_id == "W-9003"
    assert a.tlp == "CLEAR"
    assert "198.51.100[.]23" in a.text


def test_alert_id_prefers_official_pattern():
    a = parse_alert_text("מספר 1234 משתמשים נפגעו\nALERT-CERT-IL-W-1816")
    assert a.alert_id == "W-1816"


def test_alert_id_from_filename_then_hebrew():
    assert parse_alert_text("טקסט", source="ALERT-CERT-IL-W-1816.pdf").alert_id == "W-1816"
    assert parse_alert_text("מס' התרעה: 1816").alert_id == "1816"
