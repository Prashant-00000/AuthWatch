"""R001: Brute force detection rule (MITRE ATT&CK T1110.001)."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta

from authwatch.models import EVENT_LOGIN_FAILURE, Alert, Event
from authwatch.rules.base import AlertAccumulator, DetectionRule, merge_window_trigger


class BruteForceRule(DetectionRule):
    """Detect repeated failed logins from a single IP within a sliding window."""

    id = "R001"
    name = "Brute Force Login Burst"
    mitre_technique = "T1110.001"
    recommended_action = (
        "Block or rate-limit the source IP at the perimeter/firewall, verify whether any "
        "targeted accounts logged in successfully, and enforce MFA/lockout policies."
    )
    allowlist_exempt = True

    def __init__(
        self,
        threshold: int = 5,
        window_seconds: int = 120,
        quiet_gap_seconds: int = 300,
    ) -> None:
        """Initialize R001 with failure threshold, window, and alert merge gap."""
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self.quiet_gap = timedelta(seconds=quiet_gap_seconds)

    def _severity_for_count(self, event_count: int) -> str:
        """Escalate severity from medium to high at 2x the failure threshold."""
        if event_count >= self.threshold * 2:
            return "high"
        return "medium"

    def evaluate(self, events: list[Event]) -> list[Alert]:
        """Scan time-sorted events for per-IP failed login bursts."""
        windows: dict[str, deque[tuple[int, Event]]] = defaultdict(deque)
        active_alerts: dict[str, AlertAccumulator] = {}
        completed_alerts: list[AlertAccumulator] = []

        for idx, event in enumerate(events):
            if event.event_type != EVENT_LOGIN_FAILURE or not event.source_ip:
                continue

            dq = windows[event.source_ip]
            dq.append((idx, event))
            while dq and (event.timestamp - dq[0][1].timestamp) > self.window:
                dq.popleft()

            if len(dq) >= self.threshold:
                merge_window_trigger(
                    active_alerts=active_alerts,
                    completed_alerts=completed_alerts,
                    key=event.source_ip,
                    window_items=list(dq),
                    quiet_gap=self.quiet_gap,
                    rule_id=self.id,
                    title=f"Brute force attempt from {event.source_ip}",
                    mitre_technique=self.mitre_technique,
                    recommended_action=self.recommended_action,
                    severity_fn=self._severity_for_count,
                    source_ip=event.source_ip,
                )

        completed_alerts.extend(active_alerts.values())
        return [acc.to_alert() for acc in completed_alerts]
