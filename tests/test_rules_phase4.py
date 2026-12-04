"""Tests for rules R005 (off-hours), R006 (blocklist), and allowlist suppression."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from authwatch.config import AuthWatchConfig
from authwatch.engine import DetectionEngine
from authwatch.models import EVENT_LOGIN_FAILURE, EVENT_LOGIN_SUCCESS, Event
from authwatch.rules import BlocklistRule, OffHoursLoginRule, load_blocklist


def _ev(
    ts: datetime,
    event_type: str = EVENT_LOGIN_SUCCESS,
    ip: str = "198.51.100.10",
    user: str = "alice",
) -> Event:
    """Create a concise test Event."""
    return Event(
        timestamp=ts,
        host="web01",
        source_ip=ip,
        username=user,
        event_type=event_type,
        raw_line=f"{ts.isoformat()} web01 {event_type} user={user} ip={ip}",
        source_format="linux",
    )


def test_r005_off_hours_positive_negative_and_boundaries() -> None:
    """R005 fires on successful logins outside [start, end) and ignores failures."""
    rule = OffHoursLoginRule(
        enabled=True,
        business_hours_start="08:00",
        business_hours_end="18:00",
        check_weekends=False,
    )

    # Inside business hours (08:00:00 and 17:59:59) + off-hours failure -> no alert
    negative_events = [
        _ev(datetime(2026, 3, 10, 8, 0, 0), EVENT_LOGIN_SUCCESS),
        _ev(datetime(2026, 3, 10, 17, 59, 59), EVENT_LOGIN_SUCCESS),
        _ev(datetime(2026, 3, 10, 2, 30, 0), EVENT_LOGIN_FAILURE),
    ]
    assert rule.evaluate(negative_events) == []

    # Off-hours boundaries: 07:59:59 and 18:00:00 -> 2 low alerts
    positive_events = [
        _ev(datetime(2026, 3, 10, 7, 59, 59), EVENT_LOGIN_SUCCESS),
        _ev(datetime(2026, 3, 10, 18, 0, 0), EVENT_LOGIN_SUCCESS),
    ]
    alerts = rule.evaluate(positive_events)
    assert len(alerts) == 2
    assert all(a.rule_id == "R005" and a.severity == "low" for a in alerts)

    # Disabled toggle
    disabled_rule = OffHoursLoginRule(enabled=False)
    assert disabled_rule.evaluate(positive_events) == []


def test_r005_weekend_option() -> None:
    """When check_weekends=True, daytime Saturday/Sunday logins trigger R005."""
    # 2026-03-14 is a Saturday
    sat_noon = [_ev(datetime(2026, 3, 14, 12, 0, 0), EVENT_LOGIN_SUCCESS)]
    assert OffHoursLoginRule(check_weekends=False).evaluate(sat_noon) == []
    alerts = OffHoursLoginRule(check_weekends=True).evaluate(sat_noon)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R005"


def test_r006_blocklist_loading_and_detection(tmp_path: Path) -> None:
    """R006 matches IPs and CIDRs in blocklist and escalates to critical on success."""
    bl_file = tmp_path / "ips.txt"
    bl_file.write_text(
        """
# Known hostile test ranges (RFC 5737)
203.0.113.99 # brute force host
192.0.2.128/28
""",
        encoding="utf-8",
    )
    networks = load_blocklist(bl_file)
    rule = BlocklistRule(blocklist_networks=networks, quiet_gap_seconds=300)

    base = datetime(2026, 3, 10, 10, 0, 0)
    # Benign non-listed IP -> no alert
    assert rule.evaluate([_ev(base, EVENT_LOGIN_FAILURE, ip="198.51.100.5")]) == []

    # Failure only from blocklisted CIDR -> high
    fail_only = [_ev(base, EVENT_LOGIN_FAILURE, ip="192.0.2.130")]
    alerts_high = rule.evaluate(fail_only)
    assert len(alerts_high) == 1
    assert alerts_high[0].severity == "high"
    assert alerts_high[0].rule_id == "R006"

    # Failure + success from blocklisted IP -> merged into 1 critical alert
    mixed = [
        _ev(base, EVENT_LOGIN_FAILURE, ip="203.0.113.99"),
        _ev(base + timedelta(seconds=20), EVENT_LOGIN_SUCCESS, ip="203.0.113.99"),
    ]
    alerts_crit = rule.evaluate(mixed)
    assert len(alerts_crit) == 1
    assert alerts_crit[0].severity == "critical"
    assert alerts_crit[0].event_count == 2


def test_r006_blocklist_errors(tmp_path: Path) -> None:
    """Missing or invalid blocklist files raise descriptive errors."""
    with pytest.raises(FileNotFoundError):
        load_blocklist(tmp_path / "missing.txt")

    bad_bl = tmp_path / "bad.txt"
    bad_bl.write_text("203.0.113.5\nnot-an-ip\n", encoding="utf-8")
    with pytest.raises(ValueError, match="line 2"):
        load_blocklist(bad_bl)


def test_allowlist_suppresses_r001_r002_r005_but_not_r003() -> None:
    """Allowlisted scanner IP suppresses R001, R002, and R005 while keeping R003."""
    cfg = AuthWatchConfig()
    cfg.engine.allowlist = ["198.51.100.0/24"]

    scanner_ip = "198.51.100.50"
    off_hours_base = datetime(2026, 3, 10, 2, 0, 0)
    events = [
        _ev(
            off_hours_base + timedelta(seconds=i * 5),
            EVENT_LOGIN_FAILURE,
            ip=scanner_ip,
            user=f"u{i}",
        )
        for i in range(5)
    ]
    # Off-hours success for u0 from same allowlisted IP after 5 failures for u0?
    # Let's make 5 failures for u0 specifically so R003 fires even though allowlisted.
    u0_failures = [
        _ev(
            off_hours_base + timedelta(seconds=30 + i * 5),
            EVENT_LOGIN_FAILURE,
            ip=scanner_ip,
            user="u0",
        )
        for i in range(5)
    ]
    u0_success = [
        _ev(
            off_hours_base + timedelta(seconds=60),
            EVENT_LOGIN_SUCCESS,
            ip=scanner_ip,
            user="u0",
        )
    ]

    engine = DetectionEngine(cfg)
    alerts = engine.run(events + u0_failures + u0_success)
    rule_ids = {a.rule_id for a in alerts}
    assert "R001" not in rule_ids
    assert "R002" not in rule_ids
    assert "R005" not in rule_ids
    assert "R003" in rule_ids
