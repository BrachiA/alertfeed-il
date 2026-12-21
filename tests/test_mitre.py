from alertfeed.mitre import map_techniques


def ids(text):
    return [m.technique_id for m in map_techniques(text)]


def test_hebrew_keywords_with_prefixes():
    got = ids("קמפיין הפישינג כלל קישור זדוני ובכופרה")
    assert "T1566" in got and "T1566.002" in got and "T1486" in got


def test_english_keywords():
    assert "T1498" in ids("A DDoS attack on banks")


def test_no_false_match():
    assert ids("עדכון תוכנה רגיל") == []


def test_url_format():
    m = map_techniques("phishing")[0]
    assert m.url == "https://attack.mitre.org/techniques/T1566/"
    sub = [x for x in map_techniques("malicious link") if x.technique_id == "T1566.002"][0]
    assert sub.url.endswith("/T1566/002/")
