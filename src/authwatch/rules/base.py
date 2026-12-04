"""Base abstractions and alert-merging helpers for detection rules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from authwatch.models import MAX_EVIDENCE_LINES, Alert, Event, cap_evidence


@dataclass(slots=True)
class AlertAccumulator:
    """Mutable builder that merges a continuous burst of events into one ``Alert``.

    Attributes:
        rule_id: Rule identifier (e.g. ``"R001"``).
        title: Alert title.
        severity: Current severity level (may escalate as more events merge).
        mitre_technique: MITRE ATT&CK technique ID(s).
        source_ip: Associated source IP address.
        recommended_action: SOC response recommendation.
        first_seen: Timestamp of the earliest merged event.
        last_seen: Timestamp of the latest merged event.
        event_count: Total distinct events merged into this alert.
        usernames: Ordered list of unique non-empty usernames seen.
        raw_lines: Up to ``MAX_EVIDENCE_LINES`` raw log lines retained for evidence.
        last_merged_index: Index of the last event incorporated, preventing double-counting.
    """

    rule_id: str
    title: str
    severity: str
    mitre_technique: str
    source_ip: str
    recommended_action: str
    first_seen: datetime
    last_seen: datetime
    event_count: int = 0
    usernames: list[str] = field(default_factory=list)
    _seen_users: set[str] = field(default_factory=set)
    raw_lines: list[str] = field(default_factory=list)
    last_merged_index: int = -1

    def add_event(self, event_index: int, event: Event) -> None:
        """Incorporate an event if it has not already been merged into this alert."""
        if event_index <= self.last_merged_index:
            return
        self.last_merged_index = event_index
        if event.timestamp < self.first_seen:
            self.first_seen = event.timestamp
        if event.timestamp > self.last_seen:
            self.last_seen = event.timestamp
        self.event_count += 1
        if event.username and event.username not in self._seen_users:
            self._seen_users.add(event.username)
            self.usernames.append(event.username)
        if len(self.raw_lines) < MAX_EVIDENCE_LINES:
            self.raw_lines.append(event.raw_line)

    def to_alert(self, alert_id: str = "") -> Alert:
        """Finalize this accumulator into an immutable-shaped ``Alert``."""
        return Alert(
            id=alert_id,
            rule_id=self.rule_id,
            title=self.title,
            severity=self.severity,
            mitre_technique=self.mitre_technique,
            first_seen=self.first_seen,
            last_seen=self.last_seen,
            source_ip=self.source_ip,
            usernames=list(self.usernames),
            event_count=self.event_count,
            evidence=cap_evidence(self.raw_lines, total_count=self.event_count),
            recommended_action=self.recommended_action,
        )


def merge_window_trigger(
    active_alerts: dict[str, AlertAccumulator],
    completed_alerts: list[AlertAccumulator],
    key: str,
    window_items: list[tuple[int, Event]],
    quiet_gap: timedelta,
    rule_id: str,
    title: str,
    mitre_technique: str,
    recommended_action: str,
    severity_fn: Callable[[int], str],
    source_ip: str,
) -> None:
    """Create or extend an ``AlertAccumulator`` for a sliding-window rule trigger.

    If an active alert exists for ``key`` and ``window_items[0][1].timestamp -
    active.last_seen <= quiet_gap``, the new window events are merged into it
    without double-counting. Otherwise the previous active alert is finalized and
    a new accumulator is started.

    Args:
        active_alerts: Map of grouping key to currently open ``AlertAccumulator``.
        completed_alerts: List where finalized ``AlertAccumulator`` objects are stored.
        key: Grouping key (e.g. ``source_ip``).
        window_items: List of ``(event_index, Event)`` currently in the sliding window.
        quiet_gap: Maximum silence duration before starting a new alert.
        rule_id: Emitting rule ID.
        title: Alert title.
        mitre_technique: MITRE ATT&CK technique ID.
        recommended_action: Analyst remediation guidance.
        severity_fn: Callable taking the alert's ``event_count`` and returning severity.
        source_ip: Source IP to record on the alert.
    """
    window_start_ts = window_items[0][1].timestamp
    active = active_alerts.get(key)
    if active is not None and (window_start_ts - active.last_seen) > quiet_gap:
        completed_alerts.append(active)
        active = None

    if active is None:
        active = AlertAccumulator(
            rule_id=rule_id,
            title=title,
            severity=severity_fn(len(window_items)),
            mitre_technique=mitre_technique,
            source_ip=source_ip,
            recommended_action=recommended_action,
            first_seen=window_start_ts,
            last_seen=window_items[-1][1].timestamp,
        )
        active_alerts[key] = active

    for idx, ev in window_items:
        active.add_event(idx, ev)
    active.severity = severity_fn(active.event_count)


class DetectionRule(ABC):
    """Abstract base class for all ``authwatch`` detection rules."""

    id: str
    name: str
    mitre_technique: str
    recommended_action: str
    allowlist_exempt: bool = False

    @abstractmethod
    def evaluate(self, events: list[Event]) -> list[Alert]:
        """Evaluate chronologically sorted events and return emitted ``Alert`` objects.

        Args:
            events: Time-sorted normalized ``Event`` instances.

        Returns:
            List of emitted ``Alert`` objects (alert IDs may be empty placeholders
            and are finalized by ``DetectionEngine``).
        """
