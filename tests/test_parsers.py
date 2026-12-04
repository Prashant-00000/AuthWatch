"""Tests for Linux auth.log and Windows Security CSV parsers."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from authwatch.models import (
    EVENT_ACCOUNT_CREATED,
    EVENT_GROUP_MEMBER_ADDED,
    EVENT_LOGIN_FAILURE,
    EVENT_LOGIN_SUCCESS,
)
from authwatch.parsers import parse_file, parse_linux_lines, parse_windows_lines


def test_parse_linux_all_supported_patterns() -> None:
    """All required Linux auth.log patterns normalize into expected Event fields."""
    lines = [
        (
            "Jan  5 14:22:01 web01 sshd[1001]: "
            "Failed password for alice from 192.0.2.10 port 51234 ssh2"
        ),
        (
            "Jan  5 14:22:05 web01 sshd[1002]: "
            "Failed password for invalid user admin from 192.0.2.10 port 51235 ssh2"
        ),
        "Jan  5 14:22:10 web01 sshd[1003]: Invalid user testuser from 198.51.100.20",
        (
            "Jan 15 09:05:11 web01 sshd[1004]: "
            "Accepted password for bob from 203.0.113.5 port 40001 ssh2"
        ),
        (
            "Jan 15 09:10:00 web01 sshd[1005]: "
            "Accepted publickey for deploy from 203.0.113.6 port 40002 ssh2"
        ),
        (
            "Jan 15 09:12:00 web01 useradd[2001]: "
            "new user: name=backdoor, UID=1005, GID=1005, home=/home/backdoor, shell=/bin/bash"
        ),
        "Jan 15 09:12:30 web01 usermod[2002]: add 'backdoor' to group 'sudo'",
        "",
    ]
    res = parse_linux_lines(lines, year=2026)
    assert res.total_lines == 7
    assert res.skipped_lines == 0
    assert len(res.events) == 7

    ev0, ev1, ev2, ev3, ev4, ev5, ev6 = res.events
    assert ev0.timestamp == datetime(2026, 1, 5, 14, 22, 1)
    assert ev0.host == "web01"
    assert ev0.source_ip == "192.0.2.10"
    assert ev0.username == "alice"
    assert ev0.event_type == EVENT_LOGIN_FAILURE
    assert ev0.source_format == "linux"
    assert ev0.raw_line == lines[0]

    assert ev1.event_type == EVENT_LOGIN_FAILURE
    assert ev1.username == "admin"
    assert ev1.metadata.get("invalid_user") == "true"

    assert ev2.event_type == EVENT_LOGIN_FAILURE
    assert ev2.username == "testuser"
    assert ev2.source_ip == "198.51.100.20"

    assert ev3.event_type == EVENT_LOGIN_SUCCESS
    assert ev3.username == "bob"
    assert ev3.metadata.get("auth_method") == "password"

    assert ev4.event_type == EVENT_LOGIN_SUCCESS
    assert ev4.username == "deploy"
    assert ev4.metadata.get("auth_method") == "publickey"

    assert ev5.event_type == EVENT_ACCOUNT_CREATED
    assert ev5.username == "backdoor"
    assert ev5.source_ip == ""

    assert ev6.event_type == EVENT_GROUP_MEMBER_ADDED
    assert ev6.username == "backdoor"
    assert ev6.metadata.get("group") == "sudo"


def test_parse_linux_malformed_lines_are_skipped_and_counted() -> None:
    """Malformed timestamps, invalid IPs, and unrelated lines do not crash."""
    lines = [
        "not a syslog line at all",
        "Feb 30 10:00:00 web01 sshd[1]: Failed password for bob from 192.0.2.1 port 22 ssh2",
        "Mar 10 10:00:00 web01 sshd[2]: Failed password for bob from 999.0.0.1 port 22 ssh2",
        "Mar 10 10:00:01 web01 cron[3]: (root) CMD (/usr/bin/run-parts)",
        (
            "Mar 10 10:01:00 web01 sshd[4]: "
            "Accepted password for alice from 198.51.100.5 port 2222 ssh2"
        ),
    ]
    res = parse_linux_lines(lines, year=2026)
    assert res.total_lines == 5
    assert res.skipped_lines == 4
    assert len(res.events) == 1
    assert res.events[0].username == "alice"
    assert len(res.skipped_samples) == 4


def test_parse_windows_all_event_ids_and_formats() -> None:
    """Windows Security CSV parser handles 4625, 4624, 4720, and 4732."""
    lines = [
        "\ufeffTimeCreated,EventID,TargetUserName,IpAddress,LogonType,Computer,GroupName,MemberName",
        "2026-03-15T14:22:01Z,4625,CORP\\alice,192.0.2.10,3,DC01,,",
        "2026-03-15 14:23:00,4624,alice,192.0.2.10,10,DC01,,",
        "03/15/2026 02:24:00 PM,4720,svc_temp,-,2,DC01,,",
        (
            "2026-03-15T14:25:00+00:00,4732,Administrators,-,2,DC01,Administrators,"
            '"CN=svc_temp,CN=Users,DC=corp,DC=local"'
        ),
    ]
    res = parse_windows_lines(lines)
    assert res.total_lines == 4
    assert res.skipped_lines == 0
    assert len(res.events) == 4

    e0, e1, e2, e3 = res.events
    assert e0.event_type == EVENT_LOGIN_FAILURE
    assert e0.username == "alice"
    assert e0.source_ip == "192.0.2.10"
    assert e0.host == "DC01"
    assert e0.source_format == "windows"
    assert e0.timestamp == datetime(2026, 3, 15, 14, 22, 1)

    assert e1.event_type == EVENT_LOGIN_SUCCESS
    assert e1.metadata["logon_type"] == "10"

    assert e2.event_type == EVENT_ACCOUNT_CREATED
    assert e2.username == "svc_temp"
    assert e2.source_ip == ""
    assert e2.timestamp == datetime(2026, 3, 15, 14, 24, 0)

    assert e3.event_type == EVENT_GROUP_MEMBER_ADDED
    assert e3.username == "svc_temp"
    assert e3.metadata["group"] == "Administrators"


def test_parse_windows_missing_columns_and_malformed_rows() -> None:
    """Missing optional columns are tolerated; malformed rows are skipped safely."""
    lines = [
        "TimeCreated,EventID,TargetUserName",
        "2026-03-15T09:00:00,4624,alice",
        "bad-timestamp,4624,alice",
        "2026-03-15T09:05:00,9999,alice",
        "2026-03-15T09:06:00,4625,bob,extra_unexpected_col",
    ]
    res = parse_windows_lines(lines)
    assert res.total_lines == 4
    assert res.skipped_lines == 3
    assert len(res.events) == 1
    assert res.events[0].host == "unknown"
    assert res.events[0].source_ip == ""
    assert res.events[0].username == "alice"


def test_parse_file_dispatch_and_errors(tmp_path: Path) -> None:
    """parse_file dispatches linux/windows and raises clean errors on bad args."""
    log_path = tmp_path / "auth.log"
    log_path.write_text(
        (
            "Apr  2 11:00:00 srv1 sshd[99]: "
            "Accepted password for carol from 203.0.113.44 port 50000 ssh2\n"
        ),
        encoding="utf-8",
    )
    res = parse_file(log_path, "linux", year=2025)
    assert len(res.events) == 1
    assert res.events[0].timestamp.year == 2025

    with pytest.raises(ValueError, match="Unsupported log format"):
        parse_file(log_path, "syslog")

    with pytest.raises(FileNotFoundError):
        parse_file(tmp_path / "does_not_exist.log", "linux")
