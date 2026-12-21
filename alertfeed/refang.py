"""Undo common "defanging" so indicators can be parsed.

Analysts often write indicators in a harmless form (hxxp://evil[.]com) so nobody
clicks them by mistake. Extraction needs the real form back.
"""

import re

_REPLACEMENTS = [
    (re.compile(r"h[x]{2}p(s?)://", re.IGNORECASE), r"http\1://"),
    (re.compile(r"h[x]{2}p(s?)\[:\]//", re.IGNORECASE), r"http\1://"),
    (re.compile(r"(?i)\bfxp://"), "ftp://"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[@\]|\(@\)|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\[/\]"), "/"),
]


def refang(text: str) -> str:
    """Return text with defanged indicators restored to their real form."""
    for pattern, repl in _REPLACEMENTS:
        text = pattern.sub(repl, text)
    return text


def defang(value: str) -> str:
    """Make an indicator safe to show in a human report."""
    value = re.sub(r"(?i)^http", "hxxp", value)
    return value.replace(".", "[.]")
