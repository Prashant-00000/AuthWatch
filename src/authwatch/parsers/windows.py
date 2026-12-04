"""Parser for Windows Security event logs exported as CSV."""

from __future__ import annotations

import csv
import ipaddress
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

WINDOWS_EVENT_MAP: dict[str, str] = {
    "4625": EVENT_LOGIN_FAILURE,
    "4624": EVENT_LOGIN_SUCCESS,
    "4720": EVENT_ACCOUNT_CREATED,
    "4732": EVENT_GROUP_MEMBER_ADDED,
}

_LOCAL_IP_PLACEHOLDERS = frozenset({"", "-", "::", "n/a", "null", "none", "local"})
_MAX_SKIPPED_SAMPLES = 5

_TIME_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%m/%d/%Y %I:%M:%S %p",
    "%m/%d/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
)


def _parse_windows_timestamp(value: str) -> datetime | None:
    """Parse a Windows Event CSV TimeCreated string into a naive datetime."""
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is not None:
            return dt.astimezone(UTC).replace(tzinfo=None)
        return dt
    except ValueError:
        pass

    for fmt in _TIME_FORMATS:
        try:
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    return None


def _normalize_ip(value: str) -> tuple[bool, str]:
    """Normalize Windows IpAddress value.

    Returns:
        ``(is_valid, normalized_ip)``. Placeholders like ``"-"`` return
        ``(True, "")``. Non-placeholder strings that are not valid IPv4/IPv6
        addresses return ``(False, "")``.
    """
    cleaned = value.strip()
    if cleaned.lower() in _LOCAL_IP_PLACEHOLDERS:
        return True, ""
    try:
        return True, str(ipaddress.ip_address(cleaned))
    except ValueError:
        return False, ""


def _extract_member_name(value: str) -> str:
    """Extract a short username from Windows MemberName formats (CN=... or DOMAIN\\user)."""
    cleaned = value.strip()
    if not cleaned:
        return ""
    if cleaned.upper().startswith("CN="):
        first_rdn = cleaned.split(",", 1)[0]
        return first_rdn[3:].strip()
    if "\\" in cleaned:
        return cleaned.split("\\", 1)[1].strip()
    return cleaned


def _extract_username(value: str) -> str:
    """Normalize TargetUserName, stripping optional DOMAIN\\ prefix."""
    cleaned = value.strip()
    if "\\" in cleaned:
        return cleaned.split("\\", 1)[1].strip()
    return cleaned


def parse_windows_lines(lines: Iterable[str]) -> ParseResult:
    """Parse Windows Security CSV lines into a ``ParseResult``.

    Expected columns (case-insensitive, extra/missing columns tolerated):
    ``TimeCreated``, ``EventID``, ``TargetUserName``, ``IpAddress``,
    ``LogonType``, ``Computer``, ``GroupName``, ``MemberName``.

    Malformed rows, rows missing required ``TimeCreated`` or ``EventID``, or
    unsupported event IDs are counted in ``skipped_lines`` and never raise.

    Args:
        lines: Iterable of raw CSV lines (including header).

    Returns:
        ``ParseResult`` containing normalized events and skip statistics.
    """
    events: list[Event] = []
    total_lines = 0
    skipped_lines = 0
    skipped_samples: list[str] = []

    headers: list[str] | None = None

    for raw_line in lines:
        raw = raw_line.rstrip("\r\n")
        if not raw.strip():
            continue

        if headers is None:
            try:
                parsed_header = next(csv.reader([raw.lstrip("\ufeff")]))
            except csv.Error:
                total_lines += 1
                skipped_lines += 1
                if len(skipped_samples) < _MAX_SKIPPED_SAMPLES:
                    skipped_samples.append(raw)
                continue
            headers = [col.strip().lower() for col in parsed_header]
            continue

        total_lines += 1
        try:
            fields = next(csv.reader([raw]))
        except csv.Error:
            skipped_lines += 1
            if len(skipped_samples) < _MAX_SKIPPED_SAMPLES:
                skipped_samples.append(raw)
            continue

        # Extra unmapped CSV columns indicate a malformed/corrupted row.
        if len(fields) > len(headers):
            skipped_lines += 1
            if len(skipped_samples) < _MAX_SKIPPED_SAMPLES:
                skipped_samples.append(raw)
            continue

        row: dict[str, str] = {}
        for idx, col_name in enumerate(headers):
            if col_name:
                row[col_name] = fields[idx].strip() if idx < len(fields) else ""

        ts = _parse_windows_timestamp(row.get("timecreated", ""))
        event_id = row.get("eventid", "").strip()
        event_type = WINDOWS_EVENT_MAP.get(event_id)
        if ts is None or event_type is None:
            skipped_lines += 1
            if len(skipped_samples) < _MAX_SKIPPED_SAMPLES:
                skipped_samples.append(raw)
            continue

        ip_valid, source_ip = _normalize_ip(row.get("ipaddress", ""))
        if not ip_valid:
            skipped_lines += 1
            if len(skipped_samples) < _MAX_SKIPPED_SAMPLES:
                skipped_samples.append(raw)
            continue

        host = row.get("computer", "") or "unknown"
        target_user = _extract_username(row.get("targetusername", ""))
        member_name = _extract_member_name(row.get("membername", ""))
        group_name = row.get("groupname", "")
        logon_type = row.get("logontype", "")

        metadata: dict[str, str] = {"event_id": event_id}
        if logon_type:
            metadata["logon_type"] = logon_type

        if event_type == EVENT_GROUP_MEMBER_ADDED:
            username = member_name or target_user
            resolved_group = group_name or (target_user if member_name else "")
            if resolved_group:
                metadata["group"] = resolved_group
        else:
            username = target_user or member_name

        events.append(
            Event(
                timestamp=ts,
                host=host,
                source_ip=source_ip,
                username=username,
                event_type=event_type,
                raw_line=raw,
                source_format="windows",
                metadata=metadata,
            )
        )

    return ParseResult(
        events=events,
        total_lines=total_lines,
        skipped_lines=skipped_lines,
        skipped_samples=skipped_samples,
    )
