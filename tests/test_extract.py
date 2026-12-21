from pathlib import Path

from alertfeed.extract import extract_iocs, fix_reversed_domain

FIX = Path(__file__).parent / "fixtures"


def sample():
    return extract_iocs((FIX / "sample_alert_clear.txt").read_text(encoding="utf-8"))


def test_urls_and_domains():
    r = sample()
    assert "https://secure-update.example/login?id=7" in r.by_type("url")
    assert "payroll-portal.test" in r.by_type("domain")


def test_reversed_domain_is_fixed_and_warned():
    r = sample()
    assert "www.malware-cdn.test" in r.by_type("domain")
    assert any("reverse" in w for w in r.warnings)


def test_ips():
    r = sample()
    assert r.by_type("ipv4") == ["203.0.113.45"]
    assert "192.168.1.10" not in r.by_type("ipv4")
    assert r.by_type("ipv6") == ["2001:db8::bad:1"]


def test_email_hashes_cve():
    r = sample()
    assert r.by_type("email") == ["hr-update@payroll-portal.test"]
    assert r.by_type("sha256") == ["9f2b5c3a7d1e4f6081a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708"]
    assert r.by_type("md5") == ["5d41402abc4b2a76b9719d911017c592"]
    assert r.by_type("cve") == ["CVE-2026-12345"]


def test_publisher_and_file_names_are_not_iocs():
    r = sample()
    values = [i.value for i in r.iocs]
    assert not any("gov.il" in v for v in values)
    assert "invoice_2026.docx" not in values and "update.exe" not in values
    assert "119@cyber.gov.il" not in values


def test_no_duplicates():
    r = extract_iocs("a.example a.example A.EXAMPLE 203.0.113.9 203.0.113.9")
    assert r.by_type("domain") == ["a.example"]
    assert r.by_type("ipv4") == ["203.0.113.9"]


def test_invalid_ip_and_versions_not_ips():
    r = extract_iocs("version 10.0.19041.1 and 999.1.1.1 and 1.2.3.4.5")
    assert r.by_type("ipv4") == []


def test_hash_boundaries():
    long_hex = "a" * 10 + "0123456789abcdef" * 4  # 74 chars: not a hash
    r = extract_iocs(long_hex)
    assert r.by_type("sha256") == [] and r.by_type("md5") == []


def test_padding_hash_ignored():
    assert extract_iocs("0" * 32).by_type("md5") == []


def test_fix_reversed_domain_cases():
    assert fix_reversed_domain("com.scanmysms.www") == ("www.scanmysms.com", True)
    assert fix_reversed_domain("il.co.bank-login") == ("bank-login.co.il", True)
    assert fix_reversed_domain("www.example.com") == ("www.example.com", False)


def test_url_in_hebrew_sentence_stops_at_hebrew():
    r = extract_iocs("ראו https://bad.example/x\u05d1\u05d3\u05d9\u05e7\u05d4")
    assert r.by_type("url") == ["https://bad.example/x"]


def test_empty_text():
    r = extract_iocs("")
    assert r.iocs == [] and r.warnings == []


def test_code_names_are_not_domains():
    r = extract_iocs("השרת מריץ ASP.NET ו-System.IO וגם Node.js")
    assert r.by_type("domain") == []


def test_url_stops_at_hebrew_punctuation():
    r = extract_iocs("הקישור ״https://bad.example/p״ נשלח")
    assert r.by_type("url") == ["https://bad.example/p"]


def test_url_ip_also_listed_as_ip():
    r = extract_iocs("hxxp://203.0.113[.]77/payload")
    assert r.by_type("url") == ["http://203.0.113.77/payload"]
    assert r.by_type("ipv4") == ["203.0.113.77"]


def test_times_and_macs_are_not_ipv6():
    r = extract_iocs("בשעה 10:30:00 מכשיר 00:1a:2b:3c:4d:5e")
    assert r.by_type("ipv6") == []
