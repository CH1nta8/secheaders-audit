from __future__ import annotations
import argparse, sys
from typing import List, Optional
from . import __version__
from .scanner import SEVERITY_RANK, scan
from .report import to_console, to_json

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secheaders-audit",
        description="Passive scanner for missing security headers, weak TLS and unsafe CORS. "
                   "Read-only (a single GET per URL).")
    p.add_argument("--version", action="version", version=f"secheaders-audit {__version__}")
    p.add_argument("url", help="URL to scan, e.g. https://example.com")
    p.add_argument("--format", choices=["console", "json"], default="console")
    p.add_argument("-o", "--output")
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("--fail-on", choices=list(SEVERITY_RANK),
                   help="exit 1 if any finding is at or above this severity (for CI)")
    return p

def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    result = scan(args.url, args.timeout)
    if result.get("error"):
        print(f"Error: {result['error']}", file=sys.stderr)
        return 2
    report = {"console": to_console, "json": to_json}[args.format](result)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"Report written to {args.output}", file=sys.stderr)
    else:
        print(report)
    if args.fail_on and any(SEVERITY_RANK[f["severity"]] >= SEVERITY_RANK[args.fail_on]
                            for f in result["findings"]):
        return 1
    return 0
