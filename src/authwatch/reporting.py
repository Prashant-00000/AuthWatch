"""Report generation in JSON, CSV, Markdown, and console summary formats."""

from __future__ import annotations

import csv
import json
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from authwatch.models import SEVERITY_ORDER, Alert, ParseResult

SEVERITIES = ("critical", "high", "medium", "low")


@dataclass(slots=True)
class ReportPaths:
    """File paths produced by ``write_reports``."""

    json_path: Path
    csv_path: Path
    markdown_path: Path


def count_by_severity(alerts: list[Alert]) -> dict[str, int]:
    """Return alert counts keyed by severity in descending severity order."""
    counts = Counter(alert.severity for alert in alerts)
    return {sev: counts.get(sev, 0) for sev in SEVERITIES}


def top_offending_ips(alerts: list[Alert], limit: int = 5) -> list[tuple[str, int, int, str]]:
    """Aggregate offending source IPs sorted by alert count and event volume.

    Args:
        alerts: Emitted alerts.
        limit: Maximum number of IPs to return.

    Returns:
        List of ``(ip_label, alert_count, total_events, max_severity)`` tuples.
    """
    alert_counts: Counter[str] = Counter()
    event_totals: Counter[str] = Counter()
    max_sev: dict[str, str] = {}

    for alert in alerts:
        ip_label = alert.source_ip if alert.source_ip else "(local)"
        alert_counts[ip_label] += 1
        event_totals[ip_label] += alert.event_count
        prev = max_sev.get(ip_label, "low")
        if SEVERITY_ORDER.get(alert.severity, 0) >= SEVERITY_ORDER.get(prev, 0):
            max_sev[ip_label] = alert.severity

    ranked = sorted(
        alert_counts.keys(),
        key=lambda ip: (-alert_counts[ip], -event_totals[ip], ip),
    )
    return [
        (ip, alert_counts[ip], event_totals[ip], max_sev[ip])
        for ip in ranked[:limit]
    ]


def write_json_report(
    path: Path,
    alerts: list[Alert],
    parse_result: ParseResult,
    input_file: str,
    log_format: str,
) -> None:
    """Write structured alerts and run metadata to a JSON file."""
    payload = {
        "generated_at": datetime.now(UTC).replace(tzinfo=None).isoformat(timespec="seconds") + "Z",
        "input_file": input_file,
        "format": log_format,
        "total_lines": parse_result.total_lines,
        "parsed_events": len(parse_result.events),
        "skipped_lines": parse_result.skipped_lines,
        "alert_count": len(alerts),
        "counts_by_severity": count_by_severity(alerts),
        "alerts": [alert.to_dict() for alert in alerts],
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def write_csv_report(path: Path, alerts: list[Alert]) -> None:
    """Write flattened alerts to a CSV file."""
    fieldnames = [
        "id",
        "rule_id",
        "title",
        "severity",
        "mitre_technique",
        "first_seen",
        "last_seen",
        "source_ip",
        "usernames",
        "event_count",
        "evidence",
        "recommended_action",
    ]
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for alert in alerts:
            writer.writerow(
                {
                    "id": alert.id,
                    "rule_id": alert.rule_id,
                    "title": alert.title,
                    "severity": alert.severity,
                    "mitre_technique": alert.mitre_technique,
                    "first_seen": alert.first_seen.isoformat(),
                    "last_seen": alert.last_seen.isoformat(),
                    "source_ip": alert.source_ip,
                    "usernames": "; ".join(alert.usernames),
                    "event_count": alert.event_count,
                    "evidence": " | ".join(alert.evidence),
                    "recommended_action": alert.recommended_action,
                }
            )


def render_markdown_report(
    alerts: list[Alert],
    parse_result: ParseResult,
    input_file: str,
    log_format: str,
    triage_notes: dict[str, str] | None = None,
) -> str:
    """Render a Markdown incident summary with counts, timeline, and evidence."""
    sev_counts = count_by_severity(alerts)
    top_ips = top_offending_ips(alerts)

    lines: list[str] = [
        "# authwatch Incident Summary Report",
        "",
        "## Run Summary",
        "",
        f"- **Input file:** `{input_file}`",
        f"- **Log format:** `{log_format}`",
        f"- **Records inspected:** {parse_result.total_lines}",
        f"- **Events normalized:** {len(parse_result.events)}",
        f"- **Malformed/unrecognized lines skipped:** {parse_result.skipped_lines}",
        f"- **Total alerts:** {len(alerts)}",
        "",
        "## Alerts by Severity",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for sev in SEVERITIES:
        lines.append(f"| {sev.upper()} | {sev_counts[sev]} |")

    lines.extend(["", "## Top Offending Source IPs", ""])
    if top_ips:
        lines.extend(
            [
                "| Source IP | Alerts | Total Events | Max Severity |",
                "| --- | ---: | ---: | --- |",
            ]
        )
        for ip, a_count, ev_count, m_sev in top_ips:
            lines.append(f"| `{ip}` | {a_count} | {ev_count} | {m_sev.upper()} |")
    else:
        lines.append("No offending source IPs detected.")

    lines.extend(["", "## Chronological Alert Timeline", ""])
    if alerts:
        lines.extend(
            [
                "| ID | First Seen | Last Seen | Severity | Rule | MITRE | Source IP | Users | Events | Title |",  # noqa: E501
                "| --- | --- | --- | --- | --- | --- | --- | --- | ---: | --- |",
            ]
        )
        for alert in alerts:
            users_str = ", ".join(alert.usernames) if alert.usernames else "-"
            ip_str = alert.source_ip if alert.source_ip else "(local)"
            lines.append(
                f"| {alert.id} | {alert.first_seen.isoformat(timespec='seconds')} | "
                f"{alert.last_seen.isoformat(timespec='seconds')} | {alert.severity.upper()} | "
                f"{alert.rule_id} | {alert.mitre_technique} | `{ip_str}` | "
                f"{users_str} | {alert.event_count} | {alert.title} |"
            )
    else:
        lines.append("No alerts were triggered during this analysis window.")

    lines.extend(["", "## Alert Details & Evidence", ""])
    if not alerts:
        lines.append("No alert evidence to display.")
    for alert in alerts:
        users_str = ", ".join(alert.usernames) if alert.usernames else "(none)"
        ip_str = alert.source_ip if alert.source_ip else "(local)"
        lines.extend(
            [
                f"### {alert.id}: {alert.title}",
                "",
                f"- **Rule:** {alert.rule_id} ({alert.mitre_technique})",
                f"- **Severity:** {alert.severity.upper()}",
                (
                    f"- **Window:** {alert.first_seen.isoformat(timespec='seconds')} "
                    f"to {alert.last_seen.isoformat(timespec='seconds')}"
                ),
                f"- **Source IP:** `{ip_str}`",
                f"- **Usernames:** {users_str}",
                f"- **Event count:** {alert.event_count}",
                f"- **Recommended action:** {alert.recommended_action}",
            ]
        )
        note = (triage_notes or {}).get(alert.id) or alert.triage_note
        if note:
            lines.append(f"- **Triage summary (optional LLM summary layer):** {note}")
        lines.extend(["", "**Evidence:**", "", "```text", *alert.evidence, "```", ""])

    return "\n".join(lines).rstrip() + "\n"


def write_reports(
    out_dir: Path | str,
    alerts: list[Alert],
    parse_result: ParseResult,
    input_file: str,
    log_format: str,
    triage_notes: dict[str, str] | None = None,
) -> ReportPaths:
    """Write JSON, CSV, and Markdown reports into ``out_dir``."""
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    json_path = target_dir / "alerts.json"
    csv_path = target_dir / "alerts.csv"
    md_path = target_dir / "incident_report.md"

    write_json_report(json_path, alerts, parse_result, input_file, log_format)
    write_csv_report(csv_path, alerts)
    md_path.write_text(
        render_markdown_report(
            alerts,
            parse_result,
            input_file,
            log_format,
            triage_notes=triage_notes,
        ),
        encoding="utf-8",
    )
    return ReportPaths(json_path=json_path, csv_path=csv_path, markdown_path=md_path)


def format_console_summary(
    alerts: list[Alert],
    parse_result: ParseResult,
    input_file: str,
    log_format: str,
    report_paths: ReportPaths,
) -> str:
    """Format a concise console summary of analysis results and output files."""
    sev_counts = count_by_severity(alerts)
    top_ips = top_offending_ips(alerts, limit=3)

    lines = [
        f"authwatch analysis complete ({log_format}): {input_file}",
        (
            f"  Events: {len(parse_result.events)} parsed, "
            f"{parse_result.skipped_lines} malformed/skipped "
            f"(of {parse_result.total_lines} lines)"
        ),
        (
            f"  Alerts: {len(alerts)} total "
            f"[critical={sev_counts['critical']}, high={sev_counts['high']}, "
            f"medium={sev_counts['medium']}, low={sev_counts['low']}]"
        ),
    ]
    if top_ips:
        ip_summary = ", ".join(f"{ip} ({cnt} alerts)" for ip, cnt, _, _ in top_ips)
        lines.append(f"  Top IPs: {ip_summary}")
    lines.extend(
        [
            "  Reports written:",
            f"    - {report_paths.json_path}",
            f"    - {report_paths.csv_path}",
            f"    - {report_paths.markdown_path}",
        ]
    )
    return "\n".join(lines)
