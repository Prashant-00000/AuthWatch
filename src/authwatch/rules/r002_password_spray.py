"""R002: Password spraying detection rule (MITRE ATT&CK T1110.003)."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import timedelta

from authwatch.models import EVENT_LOGIN_FAILURE, Alert, Event
from authwatch.rules.base import AlertAccumulator, DetectionRule, merge_window_trigger


class PasswordSprayRule(DetectionRule):
    """Detect one IP failing against >= M distinct usernames within a window."""

    id = "R002"
    name = "Password Spraying"
    mitre_technique = "T1110.003"
    recommended_action = (
        "Block the spraying source IP, check targeted accounts for anomalous logins, "
        "and notify affected users to rotate weak or shared passwords."
    )
    allowlist_exempt = True

    def __init__(
        self,
        threshold: int = 4,
        window_seconds: int = 300,
        quiet_gap_seconds: int = 300,
    ) -> None:
        """Initialize R002 with distinct-username threshold, window, and merge gap."""
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self.quiet_gap = timedelta(seconds=quiet_gap_seconds)

    def _severity_for_count(self, _event_count: int) -> str:
        """Password spraying across multiple accounts is high severity."""
        return "high"

    def evaluate(self, events: list[Event]) -> list[Alert]:
        """Scan time-sorted events for single-IP failures across distinct usernames."""
        windows: dict[str, deque[tuple[int, Event]]] = defaultdict(deque)
        user_counts: dict[str, Counter[str]] = defaultdict(Counter)
        active_alerts: dict[str, AlertAccumulator] = {}
        completed_alerts: list[AlertAccumulator] = []

        for idx, event in enumerate(events):
            if event.event_type != EVENT_LOGIN_FAILURE or not event.source_ip or not event.username:
                continue

            ip = event.source_ip
            dq = windows[ip]
            counts = user_counts[ip]

            dq.append((idx, event))
            counts[event.username] += 1

            while dq and (event.timestamp - dq[0][1].timestamp) > self.window:
                _, old_event = dq.popleft()
                counts[old_event.username] -= 1
                if counts[old_event.username] <= 0:
                    del counts[old_event.username]

            if len(counts) >= self.threshold:
                merge_window_trigger(
                    active_alerts=active_alerts,
                    completed_alerts=completed_alerts,
                    key=ip,
                    window_items=list(dq),
                    quiet_gap=self.quiet_gap,
                    rule_id=self.id,
                    title=f"Password spraying from {ip}",
                    mitre_technique=self.mitre_technique,
                    recommended_action=self.recommended_action,
                    severity_fn=self._severity_for_count,
                    source_ip=ip,
                )

        completed_alerts.extend(active_alerts.values())
        return [acc.to_alert() for acc in completed_alerts]
