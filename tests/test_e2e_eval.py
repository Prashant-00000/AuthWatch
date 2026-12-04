"""End-to-end tests for synthetic data generation, analysis, and evaluation."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

from authwatch.cli import main
from authwatch.evaluate import evaluate_alerts, evaluate_files, format_evaluation_report

_RFC5737_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def test_generate_is_deterministic_and_uses_only_rfc5737_ips(tmp_path: Path) -> None:
    """Running generate twice with seed 42 yields identical RFC 5737-only datasets."""
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"

    assert main(["generate", "--out", str(out_a), "--seed", "42"]) == 0
    assert main(["generate", "--out", str(out_b), "--seed", "42"]) == 0

    for name in ("auth.log", "windows_security.csv", "labels.json"):
        assert (out_a / name).read_text(encoding="utf-8") == (out_b / name).read_text(
            encoding="utf-8"
        )

    for log_name in ("auth.log", "windows_security.csv"):
        content = (out_a / log_name).read_text(encoding="utf-8")
        found_ips = _IPV4_RE.findall(content)
        assert found_ips
        for ip_str in found_ips:
            addr = ipaddress.ip_address(ip_str)
            assert any(addr in net for net in _RFC5737_NETS), f"Non-RFC5737 IP found: {ip_str}"


def test_e2e_generate_analyze_evaluate_linux_and_windows(tmp_path: Path) -> None:
    """End-to-end: generate(seed=42) -> analyze -> evaluate for Linux and Windows."""
    data_dir = tmp_path / "data"
    linux_reports = tmp_path / "reports_linux"
    win_reports = tmp_path / "reports_windows"

    assert main(["generate", "--out", str(data_dir), "--seed", "42"]) == 0

    # Analyze Linux auth.log
    assert (
        main(
            [
                "analyze",
                "--input",
                str(data_dir / "auth.log"),
                "--format",
                "linux",
                "--year",
                "2026",
                "--out",
                str(linux_reports),
            ]
        )
        == 0
    )
    linux_alerts_payload = json.loads((linux_reports / "alerts.json").read_text(encoding="utf-8"))
    assert linux_alerts_payload["skipped_lines"] == 2
    linux_rules = {a["rule_id"] for a in linux_alerts_payload["alerts"]}
    assert {"R001", "R002", "R003", "R004", "R005"}.issubset(linux_rules)

    assert (
        main(
            [
                "evaluate",
                "--alerts",
                str(linux_reports / "alerts.json"),
                "--labels",
                str(data_dir / "labels.json"),
            ]
        )
        == 0
    )
    linux_eval = evaluate_files(linux_reports / "alerts.json", data_dir / "labels.json")
    assert linux_eval.overall_precision == 1.0
    assert linux_eval.overall_recall == 1.0
    assert linux_eval.false_positives == []
    assert linux_eval.false_negatives == []

    # Analyze Windows CSV
    assert (
        main(
            [
                "analyze",
                "--input",
                str(data_dir / "windows_security.csv"),
                "--format",
                "windows",
                "--out",
                str(win_reports),
            ]
        )
        == 0
    )
    win_alerts_payload = json.loads((win_reports / "alerts.json").read_text(encoding="utf-8"))
    assert win_alerts_payload["skipped_lines"] == 1
    win_rules = {a["rule_id"] for a in win_alerts_payload["alerts"]}
    assert {"R001", "R002", "R003", "R004", "R005"}.issubset(win_rules)

    win_eval = evaluate_files(win_reports / "alerts.json", data_dir / "labels.json")
    assert win_eval.overall_precision == 1.0
    assert win_eval.overall_recall == 1.0


def test_evaluate_reports_false_positives_and_false_negatives() -> None:
    """evaluate_alerts surfaces FPs, FNs, and accurate per-rule precision/recall."""
    labels = [
        {
            "id": "lbl-1",
            "format": "linux",
            "scenario_type": "brute_force",
            "expected_rule": "R001",
            "source_ip": "203.0.113.10",
            "start_time": "2026-03-10T10:00:00",
            "end_time": "2026-03-10T10:01:00",
        },
        {
            "id": "lbl-2",
            "format": "linux",
            "scenario_type": "password_spray",
            "expected_rule": "R002",
            "source_ip": "203.0.113.25",
            "start_time": "2026-03-10T11:00:00",
            "end_time": "2026-03-10T11:04:00",
        },
    ]
    alerts = [
        {
            "id": "ALT-0001",
            "rule_id": "R001",
            "source_ip": "203.0.113.10",
            "first_seen": "2026-03-10T10:00:00",
            "last_seen": "2026-03-10T10:01:00",
        },
        {
            "id": "ALT-0002",
            "rule_id": "R001",
            "source_ip": "192.0.2.10",
            "first_seen": "2026-03-10T12:00:00",
            "last_seen": "2026-03-10T12:00:30",
        },
    ]
    report = evaluate_alerts(alerts, labels, target_format="linux")
    assert report.per_rule["R001"].tp == 1
    assert report.per_rule["R001"].fp == 1
    assert report.per_rule["R001"].precision == 0.5
    assert report.per_rule["R001"].recall == 1.0
    assert report.per_rule["R002"].fn == 1
    assert report.per_rule["R002"].recall == 0.0
    rendered = format_evaluation_report(report)
    assert "False Positives:" in rendered
    assert "ALT-0002" in rendered
    assert "False Negatives:" in rendered
    assert "lbl-2" in rendered
