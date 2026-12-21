import json
from pathlib import Path

import pytest

from alertfeed.cli import main
from alertfeed.fetch import FetchError, alert_url, download_alert

FIX = Path(__file__).parent / "fixtures"


def test_cli_extract_to_dir_and_digest(tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["extract", str(FIX / "sample_alert_clear.txt"), "-f", "json", "-o", str(out)]) == 0
    data = json.loads((out / "sample_alert_clear.json").read_text(encoding="utf-8"))
    assert data["alert_id"] == "W-9001"
    capsys.readouterr()
    assert main(["digest", str(out)]) == 0
    md = capsys.readouterr().out
    assert "W-9001" in md and "T1566" in md


def test_cli_restricted_exit_code(capsys):
    assert main(["extract", str(FIX / "sample_alert_amber.txt")]) == 2


def test_cli_missing_file(capsys):
    assert main(["extract", "does-not-exist.txt"]) == 1


def test_cli_stix_stdout(capsys):
    assert main(["extract", str(FIX / "sample_alert_clear.txt"), "-f", "stix"]) == 0
    assert '"type": "bundle"' in capsys.readouterr().out


def test_alert_url():
    assert alert_url(1816) == "https://www.gov.il/BlobFolder/reports/alert_1816/he/ALERT-CERT-IL-W-1816.pdf"
    with pytest.raises(FetchError):
        alert_url(-1)
    with pytest.raises(FetchError):
        alert_url(5, kind="../x")


class FakeResp:
    def __init__(self, status, chunks):
        self.status_code = status
        self._chunks = chunks

    def iter_content(self, _size):
        yield from self._chunks


class FakeSession:
    def __init__(self, resp):
        self.resp = resp
        self.calls = []

    def get(self, url, **kw):
        self.calls.append((url, kw))
        return self.resp


def test_download_ok(tmp_path):
    s = FakeSession(FakeResp(200, [b"%PDF-1.7 ", b"data"]))
    p = download_alert(1816, tmp_path, session=s)
    assert p.read_bytes().startswith(b"%PDF")
    assert s.calls[0][1]["allow_redirects"] is False


def test_download_rejects_html(tmp_path):
    with pytest.raises(FetchError):
        download_alert(1, tmp_path, session=FakeSession(FakeResp(200, [b"<html>"])))


def test_download_rejects_redirect_and_errors(tmp_path):
    with pytest.raises(FetchError):
        download_alert(1, tmp_path, session=FakeSession(FakeResp(302, [])))


def test_download_size_cap(tmp_path, monkeypatch):
    import alertfeed.fetch as f

    monkeypatch.setattr(f, "MAX_PDF_BYTES", 10)
    with pytest.raises(FetchError):
        download_alert(1, tmp_path, session=FakeSession(FakeResp(200, [b"%PDF-1.7 ", b"more than ten"])))
