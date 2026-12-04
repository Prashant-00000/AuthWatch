"""Tests for data models and TOML configuration loading."""

from __future__ import annotations

from datetime import datetime, time
from pathlib import Path

import pytest

from authwatch.config import AuthWatchConfig, load_config
from authwatch.models import Alert, Event, cap_evidence


def test_load_default_config() -> None:
    """Loading with no path returns validated default thresholds."""
    cfg = load_config(None)
    assert isinstance(cfg, AuthWatchConfig)
    assert cfg.engine.quiet_gap_seconds == 300
    assert cfg.engine.allowlist == []
    assert cfg.rules.r001_brute_force.threshold == 5
    assert cfg.rules.r001_brute_force.window_seconds == 120
    assert cfg.rules.r002_password_spray.threshold == 4
    assert cfg.rules.r002_password_spray.window_seconds == 300
    assert cfg.rules.r003_success_after_failures.threshold == 5
    assert cfg.rules.r003_success_after_failures.window_seconds == 600
    assert "sudo" in cfg.rules.r004_privileged_change.privileged_groups
    assert cfg.rules.r005_off_hours.enabled is True
    assert cfg.rules.r005_off_hours.start_time() == time(8, 0)
    assert cfg.rules.r005_off_hours.end_time() == time(18, 0)


def test_load_config_example_toml() -> None:
    """The bundled config.example.toml loads cleanly and matches defaults."""
    example_path = Path(__file__).resolve().parent.parent / "config.example.toml"
    cfg = load_config(example_path)
    assert cfg.rules.r001_brute_force.threshold == 5
    assert cfg.rules.r005_off_hours.enabled is True


def test_load_config_overrides(tmp_path: Path) -> None:
    """Partial TOML config overrides specified values while keeping other defaults."""
    toml_file = tmp_path / "custom.toml"
    toml_file.write_text(
        """
[engine]
quiet_gap_seconds = 600
allowlist = ["198.51.100.10", "203.0.113.0/24"]

[rules.r001_brute_force]
threshold = 8

[rules.r005_off_hours]
enabled = false
business_hours_start = "09:30"
business_hours_end = "17:30"
""",
        encoding="utf-8",
    )
    cfg = load_config(toml_file)
    assert cfg.engine.quiet_gap_seconds == 600
    assert len(cfg.engine.allowlist_networks()) == 2
    assert cfg.rules.r001_brute_force.threshold == 8
    assert cfg.rules.r001_brute_force.window_seconds == 120
    assert cfg.rules.r005_off_hours.enabled is False
    assert cfg.rules.r005_off_hours.start_time() == time(9, 30)
    assert cfg.rules.r005_off_hours.end_time() == time(17, 30)


def test_load_config_invalid_values(tmp_path: Path) -> None:
    """Invalid allowlist CIDR, negative threshold, or missing file raise errors."""
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.toml")

    bad_cidr = tmp_path / "bad_cidr.toml"
    bad_cidr.write_text('[engine]\nallowlist = ["not-an-ip"]\n', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid allowlist"):
        load_config(bad_cidr)

    bad_thresh = tmp_path / "bad_thresh.toml"
    bad_thresh.write_text("[rules.r001_brute_force]\nthreshold = 0\n", encoding="utf-8")
    with pytest.raises(ValueError, match=">= 1"):
        load_config(bad_thresh)


def test_cap_evidence_and_alert_to_dict() -> None:
    """cap_evidence caps at 10 lines with +N more and Alert serializes cleanly."""
    lines = [f"line {i}" for i in range(15)]
    capped = cap_evidence(lines)
    assert len(capped) == 11
    assert capped[-1] == "+5 more"

    capped_with_total = cap_evidence(lines[:10], total_count=23)
    assert capped_with_total[-1] == "+13 more"

    ts = datetime(2026, 3, 15, 10, 0, 0)
    alert = Alert(
        id="ALT-0001",
        rule_id="R001",
        title="Brute force detected",
        severity="high",
        mitre_technique="T1110.001",
        first_seen=ts,
        last_seen=ts,
        source_ip="192.0.2.10",
        usernames=["alice"],
        event_count=15,
        evidence=capped,
        recommended_action="Block IP",
    )
    payload = alert.to_dict()
    assert payload["first_seen"] == "2026-03-15T10:00:00"
    assert payload["event_count"] == 15
    assert "triage_note" not in payload

    ev = Event(
        timestamp=ts,
        host="web01",
        source_ip="192.0.2.10",
        username="alice",
        event_type="login_failure",
        raw_line="raw",
        source_format="linux",
    )
    assert ev.metadata == {}
