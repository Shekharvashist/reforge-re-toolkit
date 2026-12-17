"""Evidence report rendering (Markdown)."""

from __future__ import annotations

import json


def _fmt_size(size: int | float | None) -> str:
    if size is None:
        return "-"
    size = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return f"{size:.1f} GB"


def render_markdown(report: dict) -> str:
    lines = [
        "# ReForge evidence report",
        "",
        f"- **Target:** `{report.get('target')}`",
        f"- **Kind:** {report.get('kind')}",
    ]
    if "size_bytes" in report:
        lines.append(f"- **Size:** {_fmt_size(report['size_bytes'])}")
    if "file_count" in report:
        lines.append(f"- **Files:** {report['file_count']}")
        lines.append(f"- **Total size:** {_fmt_size(report.get('total_size_bytes'))}")
    if "sha256" in report:
        lines.append(f"- **SHA-256:** `{report['sha256']}`")
    if "entropy" in report:
        lines.append(f"- **Entropy:** {report['entropy']:.2f} / 8.00")
    if "status" in report:
        lines.append(f"- **HTTP status:** {report['status']}")
    if report.get("title"):
        lines.append(f"- **Page title:** {report['title']}")

    findings = report.get("findings") or []
    lines += ["", "## Findings (claim + evidence)"]
    if findings:
        for finding in findings:
            lines.append(
                f"- **{finding['claim']}** "
                f"(confidence: {finding.get('confidence', 'unknown')})"
            )
            lines.append(f"  - Evidence: {finding.get('evidence', '-')}")
    else:
        lines.append("- No strong findings from triage alone.")

    details = report.get("format_details") or report.get("package_json") or {}
    if details:
        lines += ["", "## Format details", "", "```json",
                  json.dumps(details, indent=2, ensure_ascii=False), "```"]

    interesting = report.get("interesting_strings") or {}
    urls = interesting.get("urls") or report.get("script_urls") or []
    if urls:
        lines += ["", "## Network / script references"]
        lines += [f"- {url}" for url in urls[:25]]

    lines += ["", "## Limitations"]
    lines += [f"- {item}" for item in report.get("limitations", [])]
    lines += ["", "## Next questions"]
    lines += [f"- {item}" for item in report.get("next_questions", [])]
    lines.append("")
    return "\n".join(lines)
