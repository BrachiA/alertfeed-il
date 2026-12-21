# Threat model

alertfeed-il handles content that is about attackers, so it is designed as if its inputs were hostile.

## Assets

- The analyst's machine and network
- The integrity of the exported feed (a wrong indicator can block a legitimate service, a missing one lets an attack through)
- Respect for the sharing rules (TLP) of the source

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| Malformed or oversized PDF crashes or exhausts the parser | 25 MB cap, `%PDF` magic check, all pypdf errors caught and reported per file |
| Download is redirected to another host | Only the official gov.il alert URL pattern is built from a number and a fixed letter, redirects are not followed |
| Tool contacts attacker infrastructure (tipping off the attacker, or SSRF) | The tool never resolves, fetches or pings any extracted indicator |
| False positives block legitimate services | Allowlist, private and special IP ranges excluded, file names and code names skipped, unknown TLDs are marked for review |
| RTL text extraction silently corrupts indicators | Reversed domains are fixed and labelled, and a warning is attached to the document |
| Restricted alert is published by mistake | Export stops for anything that is not TLP:CLEAR unless `--allow-restricted` is passed |
| Exported CSV runs formulas in a spreadsheet | Cells that start with `= + - @` are prefixed with `'` |
| STIX pattern injection through a crafted indicator | Quotes and backslashes are escaped, and the bundle is validated by the `stix2` library in tests |

## Out of scope

- Verifying that an indicator is malicious. The tool converts what the source says.
- OCR of scanned alerts.
