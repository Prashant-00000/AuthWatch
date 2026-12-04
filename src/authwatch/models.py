"""Core data models for normalized authentication events and threat alerts."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

EVENT_LOGIN_FAILURE = "login_failure"
EVENT_LOGIN_SUCCESS = "login_success"
EVENT_ACCOUNT_CREATED = "account_created"
EVENT_GROUP_MEMBER_ADDED = "group_member_added"

VALID_EVENT_TYPES = frozenset(
    {
        EVENT_LOGIN_FAILURE,
        EVENT_LOGIN_SUCCESS,
        EVENT_ACCOUNT_CREATED,
        EVENT_GROUP_MEMBER_ADDED,
    }
)

SEVERITY_ORDER: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

MAX_EVIDENCE_LINES = 10


def cap_evidence(
    raw_lines: list[str],
    total_count: int | None = None,
    limit: int = MAX_EVIDENCE_LINES,
) -> list[str]:
    """Return at most ``limit`` evidence lines, appending ``+N more`` when truncated.

    Args:
        raw_lines: Collected raw log lines in chronological order.
        total_count: Optional total number of contributing events if larger than
            ``len(raw_lines)`` (e.g. when lines were already trimmed while merging).
        limit: Maximum number of raw log lines to retain before adding the
            truncation marker.

    Returns:
        List containing up to ``limit`` raw log lines plus ``"+N more"`` if
        additional events were omitted.
    """
    effective_total = max(len(raw_lines), total_count if total_count is not None else 0)
    capped = list(raw_lines[:limit])
    if effective_total > limit:
        capped.append(f"+{effective_total - limit} more")
    return capped


@dataclass(slots=True)
class Event:
    """Normalized authentication or account-management event.

    Attributes:
        timestamp: Event timestamp (naive UTC/log-local time for uniform comparison).
        host: Hostname or computer name that emitted the log.
        source_ip: Originating IP address, or ``""``/``"-"`` when local/unavailable.
        username: Target account name associated with the event.
        event_type: Normalized event category (e.g. ``login_failure``).
        raw_line: Original unparsed log line or CSV row representation.
        source_format: Log source identifier (``"linux"`` or ``"windows"``).
        metadata: Optional structured attributes such as ``group`` or ``logon_type``.
    """

    timestamp: datetime
    host: str
    source_ip: str
    username: str
    event_type: str
    raw_line: str
    source_format: str
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class ParseResult:
    """Result returned by a log parser, including malformed line statistics.

    Attributes:
        events: Successfully parsed and normalized ``Event`` objects.
        total_lines: Total non-header records inspected by the parser.
        skipped_lines: Count of malformed or unparseable records skipped.
        skipped_samples: Small sample of skipped lines for diagnostic reporting.
    """

    events: list[Event]
    total_lines: int
    skipped_lines: int
    skipped_samples: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Alert:
    """Normalized threat alert produced by a detection rule.

    Attributes:
        id: Unique alert identifier within an analysis run (e.g. ``ALT-0001``).
        rule_id: Identifier of the rule that emitted the alert (e.g. ``R001``).
        title: Human-readable alert summary title.
        severity: Alert severity (``low``, ``medium``, ``high``, or ``critical``).
        mitre_technique: Associated MITRE ATT&CK technique ID(s).
        first_seen: Timestamp of the earliest contributing event.
        last_seen: Timestamp of the latest contributing event.
        source_ip: Primary source IP address associated with the activity.
        usernames: Distinct usernames observed in contributing events.
        event_count: Total number of events grouped into this alert.
        evidence: Raw log lines capped at 10 entries plus ``"+N more"`` if truncated.
        recommended_action: Concrete SOC analyst response guidance.
        triage_note: Optional plain-English summary note added by ``--llm-summary``.
    """

    id: str
    rule_id: str
    title: str
    severity: str
    mitre_technique: str
    first_seen: datetime
    last_seen: datetime
    source_ip: str
    usernames: list[str]
    event_count: int
    evidence: list[str]
    recommended_action: str
    triage_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the alert into a JSON-compatible dictionary."""
        data: dict[str, Any] = {
            "id": self.id,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "mitre_technique": self.mitre_technique,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "source_ip": self.source_ip,
            "usernames": list(self.usernames),
            "event_count": self.event_count,
            "evidence": list(self.evidence),
            "recommended_action": self.recommended_action,
        }
        if self.triage_note is not None:
            data["triage_note"] = self.triage_note
        return data
