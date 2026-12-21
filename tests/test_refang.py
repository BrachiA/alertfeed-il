from alertfeed.refang import defang, refang


def test_refang_common_forms():
    assert refang("hxxps://evil[.]example/a") == "https://evil.example/a"
    assert refang("hXXp://a(.)b{.}c") == "http://a.b.c"
    assert refang("user[@]mail[.]test") == "user@mail.test"
    assert refang("1.2.3[dot]4") == "1.2.3.4"
    assert refang("hxxp[:]//x[.]test") == "http://x.test"


def test_defang_roundtrip():
    assert refang(defang("http://evil.example")) == "http://evil.example"
