"""Tests for JSON/CSV/Markdown report generation and the analyze CLI."""

from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path

from authwatch.cli import main
from authwatch.models import Alert, Event, ParseResult, cap_evidence
from authwatch.reporting import write_reports


def test_write_reports_json_csv_markdown(tmp_path: Path) -> None:
    """write_reports emits valid JSON, CSV, and Markdown with expected sections."""
    ts1 = datetime(2026, 3, 10, 10, 0, 0)
    ts2 = datetime(2026, 3, 10, 10, 1, 0)
    evidence_lines = [f"raw line {i}" for i in range(12)]
    alert = Alert(
        id="ALT-0001",
        rule_id="R001",
        title="Brute force attempt from 203.0.113.10",
        severity="high",
        mitre_technique="T1110.001",
        first_seen=ts1,
        last_seen=ts2,
        source_ip="203.0.113.10",
        usernames=["alice", "bob"],
        event_count=12,
        evidence=cap_evidence(evidence_lines),
        recommended_action="Block IP",
    )
    parse_res = ParseResult(
        events=[
            Event(
                timestamp=ts1,
                host="web01",
                source_ip="203.0.113.10",
                username="alice",
                event_type="login_failure",
                raw_line="raw line 0",
                source_format="linux",
            )
        ],
        total_lines=15,
        skipped_lines=3,
    )

    out_dir = tmp_path / "reports"
    paths = write_reports(out_dir, [alert], parse_res, "auth.log", "linux")

    # JSON checks
    data = json.loads(paths.json_path.read_text(encoding="utf-8"))
    assert data["alert_count"] == 1
    assert data["skipped_lines"] == 3
    assert data["counts_by_severity"]["high"] == 1
    assert data["alerts"][0]["evidence"][-1] == "+2 more"

    # CSV checks
    with paths.csv_path.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1
    assert rows[0]["id"] == "ALT-0001"
    assert rows[0]["usernames"] == "alice; bob"
    assert "+2 more" in rows[0]["evidence"]

    # Markdown checks
    md = paths.markdown_path.read_text(encoding="utf-8")
    assert "## Alerts by Severity" in md
    assert "## Top Offending Source IPs" in md
    assert "## Chronological Alert Timeline" in md
    assert "### ALT-0001: Brute force attempt from 203.0.113.10" in md
    assert "+2 more" in md


def test_cli_analyze_linux_and_blocklist(tmp_path: Path, capsys: object) -> None:
    """CLI analyze works end-to-end with --blocklist and --min-severity."""
    log_file = tmp_path / "auth.log"
    lines = [
        f"Mar 10 10:00:{i:02d} web01 sshd[100]: Failed password for alice from 203.0.113.50 port 5000{i} ssh2"  # noqa: E501
        for i in range(6)
    ]
    lines.append(
        "Mar 10 10:01:00 web01 sshd[101]: Accepted password for alice from 203.0.113.50 port 50009 ssh2"  # noqa: E501
    )
    lines.append("malformed log line")
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    blocklist = tmp_path / "ips.txt"
    blocklist.write_text("203.0.113.50\n", encoding="utf-8")

    out_dir = tmp_path / "out"
    rc = main(
        [
            "analyze",
            "--input",
            str(log_file),
            "--format",
            "linux",
            "--year",
            "2026",
            "--blocklist",
            str(blocklist),
            "--out",
            str(out_dir),
            "--min-severity",
            "high",
        ]
    )
    assert rc == 0
    payload = json.loads((out_dir / "alerts.json").read_text(encoding="utf-8"))
    assert payload["skipped_lines"] == 1
    rule_ids = {a["rule_id"] for a in payload["alerts"]}
    assert "R003" in rule_ids
    assert "R006" in rule_ids
    # R001 had 6 (<10) failures so it is medium and filtered out by --min-severity high
    assert "R001" not in rule_ids


def test_cli_missing_input_returns_nonzero(tmp_path: Path) -> None:
    """Missing input file produces a clean error exit code instead of crashing."""
    rc = main(
        [
            "analyze",
            "--input",
            str(tmp_path / "nonexistent.log"),
            "--format",
            "linux",
        ]
    )
    assert rc == 2
