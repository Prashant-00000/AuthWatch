"""R004: Privileged group change and new account creation (T1098 / T1136.001)."""

from __future__ import annotations

from datetime import timedelta

from authwatch.config import DEFAULT_PRIVILEGED_GROUPS
from authwatch.models import (
    EVENT_ACCOUNT_CREATED,
    EVENT_GROUP_MEMBER_ADDED,
    Alert,
    Event,
)
from authwatch.rules.base import AlertAccumulator, DetectionRule


class PrivilegedChangeRule(DetectionRule):
    """Detect new account creation or additions to configured privileged groups."""

    id = "R004"
    name = "Privileged Group Change or Account Creation"
    mitre_technique = "T1098 / T1136.001"
    recommended_action = (
        "Verify with change management or system owners whether the account creation or "
        "privileged group modification was authorized; disable unauthorized accounts immediately."
    )
    allowlist_exempt = False

    def __init__(
        self,
        privileged_groups: list[str] | tuple[str, ...] = DEFAULT_PRIVILEGED_GROUPS,
        quiet_gap_seconds: int = 300,
    ) -> None:
        """Initialize R004 with privileged group names and alert merge gap."""
        self.privileged_groups = {g.strip().lower() for g in privileged_groups if g.strip()}
        self.quiet_gap = timedelta(seconds=quiet_gap_seconds)

    def _is_privileged_group_event(self, event: Event) -> bool:
        """Return True if event is a group addition targeting a privileged group."""
        if event.event_type != EVENT_GROUP_MEMBER_ADDED:
            return False
        group = event.metadata.get("group", "").strip().lower()
        return bool(group and group in self.privileged_groups)

    def evaluate(self, events: list[Event]) -> list[Alert]:
        """Scan time-sorted events for account creation and privileged group adds."""
        active_alerts: dict[str, AlertAccumulator] = {}
        active_techniques: dict[str, set[str]] = {}
        completed_alerts: list[AlertAccumulator] = []

        for idx, event in enumerate(events):
            if event.event_type == EVENT_ACCOUNT_CREATED:
                technique = "T1136.001"
            elif self._is_privileged_group_event(event):
                technique = "T1098"
            else:
                continue

            key = f"{event.host}|{event.username or 'unknown'}"
            active = active_alerts.get(key)
            if active is not None and (event.timestamp - active.last_seen) > self.quiet_gap:
                completed_alerts.append(active)
                active = None

            if active is None:
                user_label = event.username or "unknown"
                active = AlertAccumulator(
                    rule_id=self.id,
                    title=f"Account/privilege change for {user_label} on {event.host}",
                    severity="high",
                    mitre_technique=technique,
                    source_ip=event.source_ip,
                    recommended_action=self.recommended_action,
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                )
                active_alerts[key] = active
                active_techniques[key] = {technique}
            else:
                active_techniques[key].add(technique)

            active.add_event(idx, event)
            active.mitre_technique = " / ".join(sorted(active_techniques[key]))

        completed_alerts.extend(active_alerts.values())
        return [acc.to_alert() for acc in completed_alerts]
