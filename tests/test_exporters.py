import csv
import io
import json
from pathlib import Path

import pytest
import stix2

from alertfeed.document import load_alert
from alertfeed.exporters import RestrictedTLPError, to_csv, to_json, to_misp, to_stix
from alertfeed.extract import IOC, ExtractionResult, extract_iocs
from alertfeed.mitre import map_techniques

FIX = Path(__file__).parent / "fixtures"


def parts(name="sample_alert_clear.txt"):
    a = load_alert(FIX / name)
    return a, extract_iocs(a.text), map_techniques(a.text)


def test_stix_bundle_parses_and_is_complete():
    a, r, t = parts()
    bundle = stix2.parse(to_stix(a, r, t), allow_custom=False)
    types = [o.type for o in bundle.objects]
    assert types.count("indicator") == len([i for i in r.iocs if i.type != "cve"])
    assert "vulnerability" in types and "report" in types and "attack-pattern" in types
    report = [o for o in bundle.objects if o.type == "report"][0]
    ids = {o.id for o in bundle.objects}
    assert all(ref in ids for ref in report.object_refs)
    rels = [o for o in bundle.objects if o.type == "relationship"]
    assert all(rel.source_ref in ids and rel.target_ref in ids for rel in rels)


def test_stix_ids_are_stable():
    a, r, t = parts()
    one = json.loads(to_stix(a, r, t))
    two = json.loads(to_stix(a, r, t))
    assert [o["id"] for o in one["objects"]] == [o["id"] for o in two["objects"]]


def test_stix_pattern_escaping():
    a, _, _ = parts()
    r = ExtractionResult([IOC("url", "http://x.example/a'b\\c")])
    bundle = stix2.parse(to_stix(a, r, []))
    ind = [o for o in bundle.objects if o.type == "indicator"][0]
    assert "\\'" in ind.pattern


def test_restricted_tlp_blocked_by_default():
    a, r, t = parts("sample_alert_amber.txt")
    for fn in (to_stix, to_misp, to_csv, to_json):
        with pytest.raises(RestrictedTLPError):
            fn(a, r, t)
    assert "198.51.100.7" in to_json(a, r, t, allow_restricted=True)


def test_misp_event_shape():
    a, r, t = parts()
    ev = json.loads(to_misp(a, r, t))["Event"]
    assert ev["date"] == "2026-12-14"
    assert {"name": "tlp:clear"} in ev["Tag"]
    types = {x["type"] for x in ev["Attribute"]}
    assert {"ip-dst", "domain", "url", "sha256", "md5", "vulnerability", "email-src"} <= types
    assert all(x["to_ids"] is False for x in ev["Attribute"] if x["type"] == "vulnerability")


def test_csv_blocks_formula_injection():
    a, _, _ = parts()
    r = ExtractionResult([IOC("domain", "=cmd.example")])
    rows = list(csv.reader(io.StringIO(to_csv(a, r, []))))
    assert rows[1][4] == "'=cmd.example"


def test_json_has_warnings():
    a, r, t = parts()
    data = json.loads(to_json(a, r, t))
    assert data["warnings"] and data["alert_id"] == "W-9001"
