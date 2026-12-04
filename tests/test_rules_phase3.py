"""Tests for rules R001-R004, sliding windows, alert merging, and DetectionEngine."""

from __future__ import annotations

from datetime import datetime, timedelta

from authwatch.config import AuthWatchConfig
from authwatch.engine import DetectionEngine
from authwatch.models import (
    EVENT_ACCOUNT_CREATED,
    EVENT_GROUP_MEMBER_ADDED,
    EVENT_LOGIN_FAILURE,
    EVENT_LOGIN_SUCCESS,
    Event,
)
from authwatch.rules import (
    BruteForceRule,
    PasswordSprayRule,
    PrivilegedChangeRule,
    SuccessAfterFailuresRule,
)


def _ev(
    ts: datetime,
    event_type: str = EVENT_LOGIN_FAILURE,
    ip: str = "203.0.113.10",
    user: str = "alice",
    host: str = "web01",
    group: str = "",
) -> Event:
    """Create a test Event concisely."""
    meta = {"group": group} if group else {}
    return Event(
        timestamp=ts,
        host=host,
        source_ip=ip,
        username=user,
        event_type=event_type,
        raw_line=f"{ts.isoformat()} {host} {event_type} user={user} ip={ip}",
        source_format="linux",
        metadata=meta,
    )


def test_r001_positive_negative_and_boundary() -> None:
    """R001 fires at >= N within window, ignores N-1 and outside-window events."""
    base = datetime(2026, 3, 10, 10, 0, 0)
    rule = BruteForceRule(threshold=5, window_seconds=120, quiet_gap_seconds=300)

    # N-1 = 4 failures -> no alert
    four_failures = [_ev(base + timedelta(seconds=i * 10)) for i in range(4)]
    assert rule.evaluate(four_failures) == []

    # 5th failure at +121s falls just outside 120s window from first event -> no alert
    outside_window = four_failures + [_ev(base + timedelta(seconds=121))]
    assert rule.evaluate(outside_window) == []

    # 5th failure at +120s is inside window -> fires 1 medium alert
    exact_boundary = four_failures + [_ev(base + timedelta(seconds=120))]
    alerts = rule.evaluate(exact_boundary)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R001"
    assert alerts[0].severity == "medium"
    assert alerts[0].event_count == 5
    assert alerts[0].first_seen == base
    assert alerts[0].last_seen == base + timedelta(seconds=120)


def test_r001_alert_merging_and_quiet_gap_split() -> None:
    """Continuous burst merges into one alert; quiet gap > threshold starts a second."""
    base = datetime(2026, 3, 10, 10, 0, 0)
    rule = BruteForceRule(threshold=5, window_seconds=120, quiet_gap_seconds=300)

    # Burst 1: 12 events 2 seconds apart (t=0..22) -> escalates to high, capped evidence
    burst1 = [_ev(base + timedelta(seconds=i * 2)) for i in range(12)]
    alerts_single = rule.evaluate(burst1)
    assert len(alerts_single) == 1
    assert alerts_single[0].event_count == 12
    assert alerts_single[0].severity == "high"
    assert len(alerts_single[0].evidence) == 11
    assert alerts_single[0].evidence[-1] == "+2 more"

    # Burst 2 after 301s quiet gap from last_seen (t=22 + 301 = 323) -> 2 alerts
    burst2_start = base + timedelta(seconds=323)
    burst2 = [_ev(burst2_start + timedelta(seconds=i * 2)) for i in range(5)]
    alerts_split = rule.evaluate(burst1 + burst2)
    assert len(alerts_split) == 2
    assert alerts_split[0].event_count == 12
    assert alerts_split[1].event_count == 5


def test_r002_password_spray_positive_negative_and_boundary() -> None:
    """R002 counts distinct usernames within window and ignores single-user repeats."""
    base = datetime(2026, 3, 10, 11, 0, 0)
    rule = PasswordSprayRule(threshold=4, window_seconds=300, quiet_gap_seconds=300)

    # 6 failures across only 3 distinct users -> does NOT fire
    three_users = [
        _ev(base + timedelta(seconds=10), user="alice"),
        _ev(base + timedelta(seconds=20), user="alice"),
        _ev(base + timedelta(seconds=30), user="bob"),
        _ev(base + timedelta(seconds=40), user="bob"),
        _ev(base + timedelta(seconds=50), user="carol"),
        _ev(base + timedelta(seconds=60), user="carol"),
    ]
    assert rule.evaluate(three_users) == []

    # 4th distinct user at +321s pushes "alice" (t=+20) outside 300s window -> no alert
    outside = three_users + [_ev(base + timedelta(seconds=321), user="dave")]
    assert rule.evaluate(outside) == []

    # 4th distinct user within window -> fires high alert with 4 usernames
    inside = three_users + [_ev(base + timedelta(seconds=90), user="dave")]
    alerts = rule.evaluate(inside)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R002"
    assert alerts[0].severity == "high"
    assert alerts[0].mitre_technique == "T1110.003"
    assert alerts[0].usernames == ["alice", "bob", "carol", "dave"]


def test_r003_success_after_failures_positive_negative_and_boundary() -> None:
    """R003 requires >= K failures for same (IP, user) within window before success."""
    base = datetime(2026, 3, 10, 12, 0, 0)
    rule = SuccessAfterFailuresRule(threshold=5, window_seconds=600, quiet_gap_seconds=300)

    # Benign typo: 3 failures then success -> no R003
    typos = [_ev(base + timedelta(seconds=i * 10), user="bob") for i in range(3)]
    typos.append(_ev(base + timedelta(seconds=40), event_type=EVENT_LOGIN_SUCCESS, user="bob"))
    assert rule.evaluate(typos) == []

    # 5 failures from IP A for bob, success from IP B for bob -> no R003
    mismatch_ip = [
        _ev(base + timedelta(seconds=i * 10), ip="192.0.2.10", user="bob")
        for i in range(5)
    ]
    mismatch_ip.append(
        _ev(
            base + timedelta(seconds=60),
            event_type=EVENT_LOGIN_SUCCESS,
            ip="192.0.2.99",
            user="bob",
        )
    )
    assert rule.evaluate(mismatch_ip) == []

    # 5 failures then success at +601s (first failure expired) -> 4 failures left -> no R003
    expired = [_ev(base + timedelta(seconds=i * 10), ip="192.0.2.10", user="bob") for i in range(5)]
    expired.append(
        _ev(
            base + timedelta(seconds=601),
            event_type=EVENT_LOGIN_SUCCESS,
            ip="192.0.2.10",
            user="bob",
        )
    )
    assert rule.evaluate(expired) == []

    # 5 failures then success within 600s -> critical alert, later normal login stays quiet
    compromise = [
        _ev(base + timedelta(seconds=i * 10), ip="192.0.2.10", user="bob") for i in range(5)
    ]
    compromise.append(
        _ev(
            base + timedelta(seconds=100),
            event_type=EVENT_LOGIN_SUCCESS,
            ip="192.0.2.10",
            user="bob",
        )
    )
    compromise.append(
        _ev(
            base + timedelta(seconds=150),
            event_type=EVENT_LOGIN_SUCCESS,
            ip="192.0.2.10",
            user="bob",
        )
    )
    alerts = rule.evaluate(compromise)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R003"
    assert alerts[0].severity == "critical"
    assert alerts[0].event_count == 6


def test_r004_privileged_group_and_account_creation() -> None:
    """R004 fires on account_created or privileged group addition, ignores normal groups."""
    base = datetime(2026, 3, 10, 13, 0, 0)
    rule = PrivilegedChangeRule(privileged_groups=["sudo", "Administrators"])

    # Non-privileged group add -> no alert
    normal_group = [
        _ev(base, event_type=EVENT_GROUP_MEMBER_ADDED, ip="", user="eve", group="developers")
    ]
    assert rule.evaluate(normal_group) == []

    # Account created + added to sudo within 30s on same host -> merged into 1 high alert
    events = [
        _ev(base, event_type=EVENT_ACCOUNT_CREATED, ip="", user="backdoor", host="web01"),
        _ev(
            base + timedelta(seconds=30),
            event_type=EVENT_GROUP_MEMBER_ADDED,
            ip="",
            user="backdoor",
            host="web01",
            group="SUDO",
        ),
    ]
    alerts = rule.evaluate(events)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "R004"
    assert alerts[0].severity == "high"
    assert alerts[0].event_count == 2
    assert alerts[0].mitre_technique == "T1098 / T1136.001"


def test_engine_sorts_events_and_assigns_deterministic_ids() -> None:
    """DetectionEngine handles unsorted input events and filters by min_severity."""
    base = datetime(2026, 3, 10, 14, 0, 0)
    events = [
        _ev(base + timedelta(seconds=50), event_type=EVENT_LOGIN_SUCCESS, user="bob"),
        *[_ev(base + timedelta(seconds=i * 5), user="bob") for i in range(5)],
    ]
    engine = DetectionEngine(AuthWatchConfig())
    all_alerts = engine.run(events)
    assert [a.id for a in all_alerts] == ["ALT-0001", "ALT-0002"]
    assert {a.rule_id for a in all_alerts} == {"R001", "R003"}

    crit_only = engine.run(events, min_severity="critical")
    assert len(crit_only) == 1
    assert crit_only[0].rule_id == "R003"
    assert crit_only[0].id == "ALT-0001"
