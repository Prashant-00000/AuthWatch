"""Parser for Linux syslog/auth.log authentication and account events."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from datetime import UTC, datetime

from authwatch.models import (
    EVENT_ACCOUNT_CREATED,
    EVENT_GROUP_MEMBER_ADDED,
    EVENT_LOGIN_FAILURE,
    EVENT_LOGIN_SUCCESS,
    Event,
    ParseResult,
)

# Standard BSD syslog prefix: "Jan  5 14:22:01 web01 sshd[1234]: message"
_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<program>[^\s:\[]+)(?:\[\d+\])?:\s*(?P<message>.+)$"
)

# Optional ISO-8601 syslog prefix: "2026-03-15T14:22:01Z web01 sshd[1234]: message"
_ISO_PREFIX_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<program>[^\s:\[]+)(?:\[\d+\])?:\s*(?P<message>.+)$"
)

_FAILED_PASSWORD_RE = re.compile(
    r"^Failed password for (?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+\d+\s+ssh2(?:\b|$)"
)

_INVALID_USER_RE = re.compile(
    r"^Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+\d+)?(?:\b|$)"
)

_ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>password|publickey)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+\d+\s+ssh2(?:\b|$)"
)

_USERADD_RE = re.compile(r"^new user:\s*name=(?P<user>[^,\s]+)")
_USERMOD_RE = re.compile(r"^add\s+'(?P<user>[^']+)'\s+to\s+group\s+'(?P<group>[^']+)'")

_MAX_SKIPPED_SAMPLES = 5


def _parse_valid_ip(candidate: str) -> str | None:
    """Validate an IPv4/IPv6 string and return normalized form, or None if invalid."""
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _parse_syslog_timestamp(month: str, day: str, time_str: str, year: int) -> datetime | None:
    """Parse a BSD syslog timestamp using ``year``."""
    normalized = f"{year} {month} {int(day):02d} {time_str}"
    try:
        return datetime.strptime(normalized, "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def _parse_iso_timestamp(ts_str: str) -> datetime | None:
    """Parse an ISO-8601 timestamp and normalize aware datetimes to UTC naive."""
    try:
        dt = datetime.fromisoformat(ts_str)
    except ValueError:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(UTC).replace(tzinfo=None)
    return dt


def parse_linux_line(line: str, year: int | None = None) -> Event | None:
    """Parse a single Linux auth.log line into an ``Event``, or ``None`` if skipped.

    Args:
        line: Raw line from a Linux ``auth.log`` file.
        year: Year to attach to BSD syslog timestamps (defaults to current year).

    Returns:
        Normalized ``Event`` if the line matches a supported authentication or
        account-management pattern, otherwise ``None``.
    """
    ref_year = year if year is not None else datetime.now().year
    raw = line.rstrip("\r\n")
    stripped = raw.strip()
    if not stripped:
        return None

    timestamp: datetime | None = None
    host = ""
    program = ""
    message = ""

    bsd_match = _SYSLOG_PREFIX_RE.match(stripped)
    if bsd_match:
        timestamp = _parse_syslog_timestamp(
            bsd_match.group("month"),
            bsd_match.group("day"),
            bsd_match.group("time"),
            ref_year,
        )
        host = bsd_match.group("host")
        program = bsd_match.group("program")
        message = bsd_match.group("message")
    else:
        iso_match = _ISO_PREFIX_RE.match(stripped)
        if not iso_match:
            return None
        timestamp = _parse_iso_timestamp(iso_match.group("ts"))
        host = iso_match.group("host")
        program = iso_match.group("program")
        message = iso_match.group("message")

    if timestamp is None:
        return None

    failed_match = _FAILED_PASSWORD_RE.match(message)
    if failed_match:
        ip = _parse_valid_ip(failed_match.group("ip"))
        if ip is None:
            return None
        meta = {"program": program}
        if failed_match.group("invalid"):
            meta["invalid_user"] = "true"
        return Event(
            timestamp=timestamp,
            host=host,
            source_ip=ip,
            username=failed_match.group("user"),
            event_type=EVENT_LOGIN_FAILURE,
            raw_line=raw,
            source_format="linux",
            metadata=meta,
        )

    invalid_match = _INVALID_USER_RE.match(message)
    if invalid_match:
        ip = _parse_valid_ip(invalid_match.group("ip"))
        if ip is None:
            return None
        return Event(
            timestamp=timestamp,
            host=host,
            source_ip=ip,
            username=invalid_match.group("user"),
            event_type=EVENT_LOGIN_FAILURE,
            raw_line=raw,
            source_format="linux",
            metadata={"program": program, "invalid_user": "true"},
        )

    accepted_match = _ACCEPTED_RE.match(message)
    if accepted_match:
        ip = _parse_valid_ip(accepted_match.group("ip"))
        if ip is None:
            return None
        return Event(
            timestamp=timestamp,
            host=host,
            source_ip=ip,
            username=accepted_match.group("user"),
            event_type=EVENT_LOGIN_SUCCESS,
            raw_line=raw,
            source_format="linux",
            metadata={"program": program, "auth_method": accepted_match.group("method")},
        )

    useradd_match = _USERADD_RE.match(message)
    if useradd_match and program == "useradd":
        return Event(
            timestamp=timestamp,
            host=host,
            source_ip="",
            username=useradd_match.group("user"),
            event_type=EVENT_ACCOUNT_CREATED,
            raw_line=raw,
            source_format="linux",
            metadata={"program": program},
        )

    usermod_match = _USERMOD_RE.match(message)
    if usermod_match and program == "usermod":
        return Event(
            timestamp=timestamp,
            host=host,
            source_ip="",
            username=usermod_match.group("user"),
            event_type=EVENT_GROUP_MEMBER_ADDED,
            raw_line=raw,
            source_format="linux",
            metadata={"program": program, "group": usermod_match.group("group")},
        )

    return None


def parse_linux_lines(lines: Iterable[str], year: int | None = None) -> ParseResult:
    """Parse an iterable of Linux auth.log lines into a ``ParseResult``.

    Blank lines are ignored; non-empty lines that cannot be parsed or do not
    represent supported events are counted in ``skipped_lines``.

    Args:
        lines: Iterable of raw log lines.
        year: Reference year for BSD syslog timestamps (defaults to current year).

    Returns:
        ``ParseResult`` containing normalized events and skip statistics.
    """
    ref_year = year if year is not None else datetime.now().year
    events: list[Event] = []
    total_lines = 0
    skipped_lines = 0
    skipped_samples: list[str] = []

    for line in lines:
        raw = line.rstrip("\r\n")
        if not raw.strip():
            continue
        total_lines += 1
        event = parse_linux_line(raw, year=ref_year)
        if event is None:
            skipped_lines += 1
            if len(skipped_samples) < _MAX_SKIPPED_SAMPLES:
                skipped_samples.append(raw)
        else:
            events.append(event)

    return ParseResult(
        events=events,
        total_lines=total_lines,
        skipped_lines=skipped_lines,
        skipped_samples=skipped_samples,
    )
