"""Map alert wording (Hebrew and English) to MITRE ATT&CK techniques.

The map is deliberately small and conservative: a keyword only maps to a
technique when the wording is specific. Every match keeps the keyword that
triggered it, so an analyst can see why.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# technique id -> (name, keywords)
TECHNIQUES: dict[str, tuple[str, list[str]]] = {
    "T1566": ("Phishing", ["פישינג", "דיוג", "phishing", "smishing", "סמישינג", "הודעות sms זדוניות"]),
    "T1566.001": ("Spearphishing Attachment", ["קובץ מצורף", "malicious attachment", "spearphishing attachment"]),
    "T1566.002": ("Spearphishing Link", ["קישור זדוני", "malicious link", "spearphishing link"]),
    "T1486": ("Data Encrypted for Impact", ["כופרה", "כופרות", "ransomware"]),
    "T1485": ("Data Destruction", ["וייפר", "wiper", "השמדת מידע", "מחיקת מידע"]),
    "T1190": ("Exploit Public-Facing Application", ["ניצול חולשה", "ניצול חולשות", "exploitation of", "exploit public-facing"]),
    "T1498": ("Network Denial of Service", ["ddos", "מניעת שירות", "denial of service"]),
    "T1110": ("Brute Force", ["brute force", "ניחוש סיסמאות", "brute-force"]),
    "T1195": ("Supply Chain Compromise", ["שרשרת אספקה", "שרשרת האספקה", "supply chain"]),
    "T1491": ("Defacement", ["השחתת אתר", "השחתת אתרים", "defacement"]),
    "T1078": ("Valid Accounts", ["חשבונות לגיטימיים", "valid accounts", "גניבת פרטי הזדהות", "credential theft"]),
}


@dataclass(frozen=True)
class TechniqueMatch:
    technique_id: str
    name: str
    keyword: str

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.technique_id.replace(".", "/") + "/"


def map_techniques(text: str) -> list[TechniqueMatch]:
    lowered = text.lower()
    matches = []
    for tid, (name, keywords) in TECHNIQUES.items():
        for kw in keywords:
            # Hebrew words take prefixes (ה, ב, ל, ו, מ, ש): allow up to two before the keyword.
            if re.search(r"(?:^|[^\w])[והבלמשכ]{0,2}" + re.escape(kw.lower()), lowered):
                matches.append(TechniqueMatch(tid, name, kw))
                break
    return matches
