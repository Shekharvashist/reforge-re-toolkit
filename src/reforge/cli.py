"""ReForge command line interface.

Examples:
    reforge analyze ./app.apk
    reforge analyze ./my-electron-app --out report.md
    reforge url https://example.com
    reforge strings ./binary --min-length 8
    reforge mcp
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyze import analyze_target, extract_strings
from .mcp_server import serve
from .report import render_markdown
from .web import analyze_url


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="reforge",
        description=(
            "Reverse-engineer triage: identify a file, app or website, "
            "collect evidence, and plan the deep dive. "
            "Use only on software you own or are authorized to examine."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    analyze = sub.add_parser("analyze", help="Triage a local file or directory")
    analyze.add_argument("path")
    analyze.add_argument("--json", action="store_true", help="Print JSON report")
    analyze.add_argument("--out", help="Also write a Markdown report to this path")

    url = sub.add_parser("url", help="Triage a website")
    url.add_argument("url")
    url.add_argument("--json", action="store_true", help="Print JSON report")
    url.add_argument("--out", help="Also write a Markdown report to this path")

    strings = sub.add_parser("strings", help="Extract printable strings")
    strings.add_argument("path")
    strings.add_argument("--min-length", type=int, default=5)

    sub.add_parser("mcp", help="Run the MCP stdio server for coding agents")
    return parser


def _emit(report: dict, as_json: bool, out: str | None) -> None:
    markdown = render_markdown(report)
    if out:
        Path(out).write_text(markdown, encoding="utf-8")
        print(f"Report written: {out}", file=sys.stderr)
    print(json.dumps(report, indent=2) if as_json else markdown)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "analyze":
            _emit(analyze_target(args.path), args.json, args.out)
        elif args.command == "url":
            _emit(analyze_url(args.url), args.json, args.out)
        elif args.command == "strings":
            data = Path(args.path).read_bytes()
            for text in extract_strings(data, min_length=args.min_length):
                print(text)
        elif args.command == "mcp":
            return serve()
    except (FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
