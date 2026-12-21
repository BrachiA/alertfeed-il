"""Write extracted alerts as STIX 2.1, MISP, CSV or plain JSON."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone

from .document import Alert
from .extract import ExtractionResult
from .mitre import TechniqueMatch

PRODUCER_NAME = "alertfeed-il (unofficial converter of CERT-IL alerts)"
_NAMESPACE = uuid.UUID("6f1a0b6e-3c1d-4c0a-9b7e-2f0c5a1d9e11")

STIX_PATTERNS = {
    "ipv4": "[ipv4-addr:value = '{v}']",
    "ipv6": "[ipv6-addr:value = '{v}']",
    "domain": "[domain-name:value = '{v}']",
    "url": "[url:value = '{v}']",
    "email": "[email-addr:value = '{v}']",
    "md5": "[file:hashes.MD5 = '{v}']",
    "sha1": "[file:hashes.'SHA-1' = '{v}']",
    "sha256": "[file:hashes.'SHA-256' = '{v}']",
}

MISP_TYPES = {
    "ipv4": ("ip-dst", "Network activity"),
    "ipv6": ("ip-dst", "Network activity"),
    "domain": ("domain", "Network activity"),
    "url": ("url", "Network activity"),
    "email": ("email-src", "Payload delivery"),
    "md5": ("md5", "Payload delivery"),
    "sha1": ("sha1", "Payload delivery"),
    "sha256": ("sha256", "Payload delivery"),
    "cve": ("vulnerability", "External analysis"),
}


class RestrictedTLPError(Exception):
    """Raised when an alert is not marked for public sharing."""


def _check_tlp(alert: Alert, allow_restricted: bool) -> None:
    if not alert.shareable_publicly and not allow_restricted:
        raise RestrictedTLPError(
            f"Alert {alert.alert_id or alert.source} is marked TLP:{alert.tlp}. "
            "Only TLP:CLEAR alerts are exported by default. Use --allow-restricted for private use."
        )


def _stix_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _stable_id(kind: str, *parts: str) -> str:
    return f"{kind}--{uuid.uuid5(_NAMESPACE, '|'.join(parts))}"


def _published(alert: Alert) -> datetime:
    if alert.published:
        return datetime(alert.published.year, alert.published.month, alert.published.day, tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def to_stix(alert: Alert, result: ExtractionResult, techniques: list[TechniqueMatch], allow_restricted: bool = False) -> str:
    import stix2

    _check_tlp(alert, allow_restricted)
    marking = {
        "CLEAR": stix2.TLP_WHITE,
        "GREEN": stix2.TLP_GREEN,
        "AMBER": stix2.TLP_AMBER,
        "AMBER+STRICT": stix2.TLP_AMBER,
        "RED": stix2.TLP_RED,
    }.get(alert.tlp)
    markings = [marking] if marking else []
    when = _published(alert)
    key = alert.alert_id or alert.source or "alert"

    identity = stix2.Identity(
        id=_stable_id("identity", "producer"),
        name=PRODUCER_NAME,
        identity_class="system",
        created=datetime(2026, 12, 22, tzinfo=timezone.utc),
        modified=datetime(2026, 12, 22, tzinfo=timezone.utc),
    )
    objects: list = [identity]

    attack_patterns = {}
    for t in techniques:
        ap = stix2.AttackPattern(
            id=_stable_id("attack-pattern", t.technique_id),
            name=t.name,
            created=when,
            modified=when,
            created_by_ref=identity.id,
            external_references=[{"source_name": "mitre-attack", "external_id": t.technique_id, "url": t.url}],
            object_marking_refs=markings,
        )
        attack_patterns[t.technique_id] = ap
        objects.append(ap)

    for ioc in result.iocs:
        if ioc.type == "cve":
            objects.append(
                stix2.Vulnerability(
                    id=_stable_id("vulnerability", ioc.value),
                    name=ioc.value,
                    created=when,
                    modified=when,
                    created_by_ref=identity.id,
                    external_references=[{"source_name": "cve", "external_id": ioc.value}],
                    object_marking_refs=markings,
                )
            )
            continue
        indicator = stix2.Indicator(
            id=_stable_id("indicator", key, ioc.type, ioc.value),
            name=f"{ioc.type}: {ioc.value}",
            description=f"From CERT-IL alert {key}. {ioc.note}".strip(),
            pattern=STIX_PATTERNS[ioc.type].format(v=_stix_escape(ioc.value)),
            pattern_type="stix",
            valid_from=when,
            created=when,
            modified=when,
            created_by_ref=identity.id,
            indicator_types=["malicious-activity"],
            object_marking_refs=markings,
        )
        objects.append(indicator)
        for ap in attack_patterns.values():
            objects.append(
                stix2.Relationship(
                    id=_stable_id("relationship", indicator.id, ap.id),
                    relationship_type="indicates",
                    source_ref=indicator.id,
                    target_ref=ap.id,
                    created=when,
                    modified=when,
                    created_by_ref=identity.id,
                    object_marking_refs=markings,
                )
            )

    report = stix2.Report(
        id=_stable_id("report", key),
        name=alert.title or f"CERT-IL alert {key}",
        published=when,
        created=when,
        modified=when,
        created_by_ref=identity.id,
        report_types=["threat-report"],
        description=(alert.sections.get("summary") or "")[:2000],
        object_refs=[o.id for o in objects if o.id != identity.id] or [identity.id],
        external_references=[{"source_name": "CERT-IL", "external_id": key}],
        object_marking_refs=markings,
    )
    objects.append(report)
    bundle = stix2.Bundle(objects=objects, id=_stable_id("bundle", key, str(len(objects))), allow_custom=False)
    return bundle.serialize(pretty=True)


def to_misp(alert: Alert, result: ExtractionResult, techniques: list[TechniqueMatch], allow_restricted: bool = False) -> str:
    _check_tlp(alert, allow_restricted)
    key = alert.alert_id or alert.source or "alert"
    attributes = []
    for ioc in result.iocs:
        misp_type, category = MISP_TYPES[ioc.type]
        attributes.append(
            {
                "uuid": str(uuid.uuid5(_NAMESPACE, f"misp|{key}|{ioc.type}|{ioc.value}")),
                "type": misp_type,
                "category": category,
                "value": ioc.value,
                "to_ids": ioc.type != "cve",
                "comment": ioc.note,
            }
        )
    tags = [{"name": f"tlp:{alert.tlp.lower()}"}] if alert.tlp != "UNKNOWN" else []
    tags += [{"name": f'misp-galaxy:mitre-attack-pattern="{t.name} - {t.technique_id}"'} for t in techniques]
    event = {
        "Event": {
            "uuid": str(uuid.uuid5(_NAMESPACE, f"misp-event|{key}")),
            "info": alert.title or f"CERT-IL alert {key}",
            "date": (alert.published or datetime.now(timezone.utc).date()).isoformat(),
            "threat_level_id": "2",
            "analysis": "2",
            "distribution": "3" if alert.shareable_publicly else "0",
            "Orgc": {"name": PRODUCER_NAME},
            "Tag": tags,
            "Attribute": attributes,
        }
    }
    return json.dumps(event, ensure_ascii=False, indent=2)


def _csv_safe(value: str) -> str:
    # Stop spreadsheet formula injection: a cell starting with = + - @ runs as a formula in Excel.
    if value and value[0] in "=+-@\t\r":
        return "'" + value
    return value


def to_csv(alert: Alert, result: ExtractionResult, techniques: list[TechniqueMatch], allow_restricted: bool = False) -> str:
    _check_tlp(alert, allow_restricted)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["alert_id", "published", "tlp", "type", "value", "note", "techniques"])
    tech = ";".join(t.technique_id for t in techniques)
    for ioc in result.iocs:
        writer.writerow(
            [_csv_safe(c) for c in (
                alert.alert_id,
                alert.published.isoformat() if alert.published else "",
                alert.tlp,
                ioc.type,
                ioc.value,
                ioc.note,
                tech,
            )]
        )
    return out.getvalue()


def to_json(alert: Alert, result: ExtractionResult, techniques: list[TechniqueMatch], allow_restricted: bool = False) -> str:
    _check_tlp(alert, allow_restricted)
    return json.dumps(
        {
            "alert_id": alert.alert_id,
            "title": alert.title,
            "published": alert.published.isoformat() if alert.published else None,
            "tlp": alert.tlp,
            "source": alert.source,
            "iocs": [{"type": i.type, "value": i.value, "note": i.note} for i in result.iocs],
            "techniques": [{"id": t.technique_id, "name": t.name, "keyword": t.keyword} for t in techniques],
            "warnings": result.warnings,
        },
        ensure_ascii=False,
        indent=2,
    )


EXPORTERS = {"stix": to_stix, "misp": to_misp, "csv": to_csv, "json": to_json}
