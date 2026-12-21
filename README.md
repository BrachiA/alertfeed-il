# alertfeed-il

**Turn Israel National Cyber Directorate (CERT-IL) alerts into machine-readable threat intelligence.**

The Directorate publishes public security alerts as Hebrew PDF files. A SOC analyst who wants the indicators inside them (IPs, domains, URLs, hashes, CVEs) has to copy them by hand into the SIEM, the firewall or a threat intel platform. `alertfeed-il` does that step automatically and outputs standard formats:

- **STIX 2.1** bundles (indicators, vulnerabilities, ATT&CK attack patterns, a report object, TLP markings)
- **MISP** events (attributes, TLP and ATT&CK galaxy tags)
- **CSV** for spreadsheets and blocklists
- **JSON** plus a **weekly Markdown digest** in Hebrew and English

> Unofficial project. Not affiliated with or endorsed by the Israel National Cyber Directorate.

## Why it is not just a regex

| Problem in real Hebrew alerts | What alertfeed-il does |
| --- | --- |
| Indicators are "defanged" (`hxxps://evil[.]com`, `user[@]mail[.]com`) | Restores them before parsing |
| Right-to-left PDF text extraction flips domain labels (`com.example.www`) | Detects reversed domains, fixes them and warns that IPs in the same file need a manual check |
| Hebrew words take prefixes (ה, ב, ל, ו...) | ATT&CK keyword mapping allows Hebrew prefixes |
| Alerts mention the publisher's own addresses and file names | Allowlist for gov.il and reference sites, file extensions are not treated as domains |
| Code names look like domains (`ASP.NET`, `System.IO`) | Upper-case TLDs are skipped |
| TLP rules matter | Only `TLP:CLEAR` alerts are exported unless you pass `--allow-restricted` |
| CSV output may be opened in Excel | Cells are protected against formula injection |

## Architecture

```mermaid
flowchart LR
    A[gov.il alert PDF] -->|fetch: size cap, PDF check, no redirects| B[PDF text]
    T[Text file] --> B
    B --> C[Metadata: ID, date, TLP, sections]
    B --> D[Refang + IOC extraction]
    D --> E[RTL domain fix + allowlist + dedupe]
    B --> F[ATT&CK mapping, Hebrew + English]
    C --> G{TLP:CLEAR?}
    E --> G
    F --> G
    G -->|yes| H[STIX 2.1]
    G -->|yes| I[MISP]
    G -->|yes| J[CSV / JSON]
    J --> K[Weekly digest]
    G -->|no| L[Skipped unless --allow-restricted]
```

## Quick start

```bash
pip install -e ".[dev]"

# Download alerts by number (from gov.il)
alertfeed fetch 1816 1817 -o alerts

# Extract indicators
alertfeed extract alerts/*.pdf -f stix -o out
alertfeed extract alerts/*.pdf -f json -o out

# Weekly summary
alertfeed digest out > digest.md
```

See [`examples/`](examples/) for real output from the sample alert in `tests/fixtures/` (a made-up alert that uses documentation-only IPs and `.example`/`.test` domains).

## Tests

```bash
pytest -q
```

The suite covers defanging, RTL domain reversal, private-IP filtering, hash boundaries, false positives (versions, times, MAC addresses, code names), TLP blocking, STIX validity and stable IDs, MISP structure, CSV injection, the CLI, and download safety checks.

## Security

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). In short: the tool treats every PDF as untrusted, never visits any indicator it extracts, and only downloads from the official alert address on gov.il.

## Limitations

- Text extraction from scanned (image) PDFs is not supported.
- IP addresses flipped by RTL extraction cannot be detected automatically. The tool warns when a document shows signs of reversal.
- The ATT&CK mapping is keyword based and intentionally small. It shows the keyword that triggered each match.

## בעברית

**alertfeed-il** הופך את התרעות הסייבר הפומביות של מערך הסייבר הלאומי (קובצי PDF בעברית) לפיד אינדיקטורים שמערכות SOC יכולות לטעון אוטומטית: STIX 2.1, MISP ו-CSV, עם מיפוי לטכניקות MITRE ATT&CK וסיכום שבועי.

הכלי מטפל בבעיות שמיוחדות להתרעות בעברית: כתובות מנוטרלות, דומיינים שיוצאים הפוכים מ-PDF מימין לשמאל, ותחיליות בעברית. הוא מייצא רק התרעות שמסומנות TLP:CLEAR, ולעולם לא נכנס לכתובות שהוא מחלץ.

הפרויקט אינו רשמי ואינו קשור למערך הסייבר הלאומי.

## License

MIT
