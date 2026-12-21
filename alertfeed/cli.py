"""Command line interface: alertfeed extract | fetch | digest."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .document import AlertReadError, load_alert
from .exporters import EXPORTERS, RestrictedTLPError
from .extract import extract_iocs
from .fetch import FetchError, download_alert
from .mitre import map_techniques


def cmd_extract(args: argparse.Namespace) -> int:
    exit_code = 0
    for path in args.files:
        try:
            alert = load_alert(Path(path))
        except (AlertReadError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            exit_code = 1
            continue
        result = extract_iocs(alert.text)
        techniques = map_techniques(alert.text)
        try:
            output = EXPORTERS[args.format](alert, result, techniques, allow_restricted=args.allow_restricted)
        except RestrictedTLPError as exc:
            print(f"skipped: {exc}", file=sys.stderr)
            exit_code = 2
            continue
        for w in result.warnings:
            print(f"warning ({Path(path).name}): {w}", file=sys.stderr)
        if args.out:
            out_dir = Path(args.out)
            out_dir.mkdir(parents=True, exist_ok=True)
            ext = {"stix": "stix.json", "misp": "misp.json", "csv": "csv", "json": "json"}[args.format]
            target = out_dir / f"{Path(path).stem}.{ext}"
            target.write_text(output, encoding="utf-8")
            print(f"wrote {target} ({len(result.iocs)} indicators)", file=sys.stderr)
        else:
            sys.stdout.write(output)
            if not output.endswith("\n"):
                sys.stdout.write("\n")
    return exit_code


def cmd_fetch(args: argparse.Namespace) -> int:
    exit_code = 0
    for n in args.numbers:
        try:
            path = download_alert(n, Path(args.out), kind=args.kind)
            print(f"saved {path}", file=sys.stderr)
        except FetchError as exc:
            print(f"error: {exc}", file=sys.stderr)
            exit_code = 1
    return exit_code


def cmd_digest(args: argparse.Namespace) -> int:
    from .digest import build_digest

    files = [p for d in args.inputs for p in (sorted(Path(d).glob("*.json")) if Path(d).is_dir() else [Path(d)])]
    files = [f for f in files if not f.name.endswith((".stix.json", ".misp.json"))]
    if not files:
        print("error: no JSON exports found (run extract with --format json first)", file=sys.stderr)
        return 1
    sys.stdout.write(build_digest(files))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="alertfeed", description="Convert CERT-IL alerts into machine-readable IOC feeds.")
    p.add_argument("--version", action="version", version=f"alertfeed {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    e = sub.add_parser("extract", help="extract indicators from alert PDF or text files")
    e.add_argument("files", nargs="+")
    e.add_argument("-f", "--format", choices=sorted(EXPORTERS), default="json")
    e.add_argument("-o", "--out", help="output directory (default: print to stdout)")
    e.add_argument("--allow-restricted", action="store_true", help="also export alerts not marked TLP:CLEAR (private use only)")
    e.set_defaults(func=cmd_extract)

    f = sub.add_parser("fetch", help="download alert PDFs from gov.il by number")
    f.add_argument("numbers", nargs="+", type=int)
    f.add_argument("-k", "--kind", default="W", choices=["W", "M", "D"])
    f.add_argument("-o", "--out", default="alerts")
    f.set_defaults(func=cmd_fetch)

    d = sub.add_parser("digest", help="weekly Markdown summary from JSON exports")
    d.add_argument("inputs", nargs="+", help="JSON files or directories")
    d.set_defaults(func=cmd_digest)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
