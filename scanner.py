"""Bulk URL scanning for PhishGuard X.

Reads many URLs at once (plain text, one per line, or a CSV column) and runs
each through the existing URL risk engine. The result is an explainable report:
every URL gets a risk score, a severity band, and the exact list of phishing
signals that fired. Reports can be written out as JSON or as a standalone HTML
page.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
from html import escape
import io
from typing import Any, Iterable

from url_checks import analyze_urls
from utils import dedupe_preserve_order

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def read_urls_from_text(text: str) -> list[str]:
    """One URL per line; blank lines and lines starting with # are ignored."""
    urls = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            urls.append(stripped)
    return dedupe_preserve_order(urls)


def read_urls_from_csv(text: str, column: str | None = None) -> list[str]:
    """Read URLs from a CSV. Uses the named column, else a column called 'url',
    else the first column."""
    reader = csv.reader(io.StringIO(text))
    rows = [row for row in reader if row]
    if not rows:
        return []

    header = [cell.strip().lower() for cell in rows[0]]
    target = (column or "url").strip().lower()
    if target in header:
        index = header.index(target)
        data_rows = rows[1:]
    elif "url" in header:
        index = header.index("url")
        data_rows = rows[1:]
    else:
        index = 0
        # No recognizable header, treat every row as data.
        data_rows = rows

    urls = [row[index].strip() for row in data_rows if len(row) > index and row[index].strip()]
    return dedupe_preserve_order(urls)


def scan_urls(urls: Iterable[str]) -> dict[str, Any]:
    cleaned = dedupe_preserve_order([url.strip() for url in urls if url and url.strip()])
    results: list[dict[str, Any]] = []

    for url in cleaned:
        analysis = analyze_urls([url])
        assessments = analysis["url_assessments"]
        assessment = assessments[0] if assessments else {}
        results.append(
            {
                "url": url,
                "hostname": assessment.get("hostname", ""),
                "registered_domain": assessment.get("registered_domain", ""),
                "risk_score": assessment.get("risk_score", 0),
                "severity": assessment.get("severity", "Low"),
                "signals": assessment.get("indicators", []),
            }
        )

    results.sort(key=lambda item: (SEVERITY_ORDER.get(item["severity"], 9), -item["risk_score"]))

    severity_counts = {level: 0 for level in SEVERITY_ORDER}
    for item in results:
        severity_counts[item["severity"]] = severity_counts.get(item["severity"], 0) + 1

    flagged = [item for item in results if item["severity"] != "Low" or item["signals"]]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_urls": len(results),
        "flagged_urls": len(flagged),
        "severity_counts": severity_counts,
        "results": results,
    }


def report_to_json(report: dict[str, Any]) -> str:
    import json

    return json.dumps(report, indent=2)


def report_to_html(report: dict[str, Any]) -> str:
    rows = []
    for item in report["results"]:
        signals = "".join(f"<li>{escape(signal)}</li>" for signal in item["signals"]) or "<li>No signals fired.</li>"
        severity = escape(item["severity"])
        rows.append(
            "<tr>"
            f'<td class="url">{escape(item["url"])}</td>'
            f'<td class="sev sev-{severity.lower()}">{severity}</td>'
            f'<td class="score">{item["risk_score"]}</td>'
            f"<td><ul>{signals}</ul></td>"
            "</tr>"
        )

    counts = report["severity_counts"]
    summary = (
        f"{report['total_urls']} URLs scanned, {report['flagged_urls']} flagged. "
        f"Critical: {counts.get('Critical', 0)}, High: {counts.get('High', 0)}, "
        f"Medium: {counts.get('Medium', 0)}, Low: {counts.get('Low', 0)}."
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PhishGuard X bulk scan report</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a2e; }}
  h1 {{ font-size: 1.4rem; }}
  .summary {{ margin-bottom: 1.5rem; color: #333; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ border: 1px solid #ccc; padding: 0.5rem 0.75rem; text-align: left; vertical-align: top; }}
  th {{ background: #f2f2f7; }}
  td.url {{ word-break: break-all; max-width: 28rem; }}
  td.score {{ text-align: right; }}
  .sev {{ font-weight: 600; }}
  .sev-critical {{ color: #b00020; }}
  .sev-high {{ color: #d1491c; }}
  .sev-medium {{ color: #9a7000; }}
  .sev-low {{ color: #2b7a0b; }}
  ul {{ margin: 0; padding-left: 1.1rem; }}
</style>
</head>
<body>
<h1>PhishGuard X bulk scan report</h1>
<p class="summary">{escape(summary)}<br>Generated at {escape(report['generated_at'])}.</p>
<table>
<thead><tr><th>URL</th><th>Severity</th><th>Score</th><th>Signals that fired</th></tr></thead>
<tbody>
{chr(10).join(rows) if rows else '<tr><td colspan="4">No URLs scanned.</td></tr>'}
</tbody>
</table>
</body>
</html>
"""
