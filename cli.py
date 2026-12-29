"""Command-line interface for PhishGuard X.

Two subcommands:

  analyze  Run the full email/URL analysis on a single message.
  scan     Bulk-scan many URLs from a file or CSV and export a JSON/HTML report.

Input for analyze can come from flags, a JSON file, or JSON on stdin, which
makes the tool easy to drop into scripts and mail-processing pipelines.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from analyzer import analyze_email_threat
from scanner import (
    read_urls_from_csv,
    read_urls_from_text,
    report_to_html,
    report_to_json,
    scan_urls,
)

RISK_EXIT_SEVERITIES = {"High", "Critical"}


def _read_file(path: str) -> str:
    source = sys.stdin if path == "-" else open(path, "r", encoding="utf-8", errors="replace")
    try:
        return source.read()
    finally:
        if source is not sys.stdin:
            source.close()


def _load_payload(args: argparse.Namespace) -> dict[str, Any]:
    if args.json_file:
        raw = _read_file(args.json_file)
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Could not parse JSON input: {exc}") from exc
        if not isinstance(payload, dict):
            raise ValueError("JSON input must be an object of email attributes.")
        return payload

    return {
        "sender_display_name": args.sender_name or "",
        "sender_email_address": args.sender_email or "",
        "email_subject": args.subject or "",
        "email_body": args.body or "",
        "urls_text": "\n".join(args.url or []),
        "displayed_link_text": args.displayed_link or "",
        "actual_destination_url": args.actual_url or "",
        "raw_headers": _read_file(args.headers_file) if args.headers_file else "",
    }


def _format_analysis_text(result: dict[str, Any]) -> str:
    lines = [
        f"PhishGuard X analysis {result['analysis_id']}",
        f"Severity: {result['severity']}  (score {result['score']}/100, confidence {result['confidence']}%)",
        f"Verdict: {result['verdict']}",
        "",
        f"Findings ({len(result['findings'])}):",
    ]
    for finding in result["findings"]:
        lines.append(
            f"  [{finding['severity'].upper()}] {finding['rule_id']}: {finding['title']}"
            f" (+{finding['score_contribution']})"
        )
    if result["recommendations"]:
        lines.append("")
        lines.append("Recommendations:")
        lines.extend(f"  - {item}" for item in result["recommendations"])
    return "\n".join(lines)


def _format_scan_text(report: dict[str, Any]) -> str:
    counts = report["severity_counts"]
    lines = [
        f"PhishGuard X bulk scan: {report['total_urls']} URLs, {report['flagged_urls']} flagged.",
        f"Critical {counts.get('Critical', 0)} / High {counts.get('High', 0)} / "
        f"Medium {counts.get('Medium', 0)} / Low {counts.get('Low', 0)}",
        "",
    ]
    for item in report["results"]:
        lines.append(f"[{item['severity']}] {item['risk_score']:>3}  {item['url']}")
        for signal in item["signals"]:
            lines.append(f"       - {signal}")
    return "\n".join(lines)


def _run_analyze(args: argparse.Namespace) -> int:
    payload = _load_payload(args)
    result = analyze_email_threat(payload)
    if args.format == "text":
        print(_format_analysis_text(result))
    else:
        print(json.dumps(result, indent=2))
    if args.fail_on_risk and result["severity"] in RISK_EXIT_SEVERITIES:
        return 2
    return 0


def _collect_scan_urls(args: argparse.Namespace) -> list[str]:
    urls: list[str] = list(args.url or [])
    if args.input:
        raw = _read_file(args.input)
        if args.csv or args.input.lower().endswith(".csv"):
            urls.extend(read_urls_from_csv(raw, args.column))
        else:
            urls.extend(read_urls_from_text(raw))
    if not urls:
        raise ValueError("No URLs to scan. Pass --url or --input.")
    return urls


def _run_scan(args: argparse.Namespace) -> int:
    report = scan_urls(_collect_scan_urls(args))
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            handle.write(report_to_json(report))
    if args.html_out:
        with open(args.html_out, "w", encoding="utf-8") as handle:
            handle.write(report_to_html(report))

    if not args.json_out and not args.html_out:
        if args.format == "text":
            print(_format_scan_text(report))
        else:
            print(report_to_json(report))
    else:
        print(
            f"Scanned {report['total_urls']} URLs, flagged {report['flagged_urls']}.",
            file=sys.stderr,
        )

    if args.fail_on_risk and any(
        item["severity"] in RISK_EXIT_SEVERITIES for item in report["results"]
    ):
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishguard",
        description="Analyze an email or bulk-scan URLs for phishing indicators.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="Analyze a single email or URL.")
    analyze.add_argument("--sender-name", help="Sender display name.")
    analyze.add_argument("--sender-email", help="Sender email address.")
    analyze.add_argument("--subject", help="Email subject line.")
    analyze.add_argument("--body", help="Email body text.")
    analyze.add_argument("--url", action="append", help="A URL to inspect (repeatable).")
    analyze.add_argument("--displayed-link", help="Link text shown to the recipient.")
    analyze.add_argument("--actual-url", help="Real destination the link resolves to.")
    analyze.add_argument("--headers-file", help="Path to a file with raw email headers.")
    analyze.add_argument(
        "--json-file", help="Read the full payload as JSON from this file, or '-' for stdin."
    )
    analyze.add_argument("--format", choices=("json", "text"), default="json")
    analyze.add_argument(
        "--fail-on-risk",
        action="store_true",
        help="Exit with code 2 when the verdict is High or Critical.",
    )
    analyze.set_defaults(func=_run_analyze)

    scan = subparsers.add_parser("scan", help="Bulk-scan many URLs and export a report.")
    scan.add_argument("--url", action="append", help="A URL to scan (repeatable).")
    scan.add_argument("--input", help="File of URLs (text, one per line) or a CSV. '-' for stdin.")
    scan.add_argument("--csv", action="store_true", help="Treat --input as CSV.")
    scan.add_argument("--column", help="CSV column holding URLs (default: 'url' or first column).")
    scan.add_argument("--json-out", help="Write the JSON report to this path.")
    scan.add_argument("--html-out", help="Write the HTML report to this path.")
    scan.add_argument("--format", choices=("json", "text"), default="json")
    scan.add_argument(
        "--fail-on-risk",
        action="store_true",
        help="Exit with code 2 when any URL is High or Critical.",
    )
    scan.set_defaults(func=_run_scan)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"error: could not read or write file: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
