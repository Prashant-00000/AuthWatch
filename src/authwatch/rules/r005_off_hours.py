"""R005: Off-hours successful login detection rule (MITRE ATT&CK T1078)."""

from __future__ import annotations

from datetime import datetime, time, timedelta

from authwatch.config import parse_hhmm
from authwatch.models import EVENT_LOGIN_SUCCESS, Alert, Event
from authwatch.rules.base import AlertAccumulator, DetectionRule


class OffHoursLoginRule(DetectionRule):
    """Detect successful logins occurring outside configured business hours."""

    id = "R005"
    name = "Off-Hours Successful Login"
    mitre_technique = "T1078"
    recommended_action = (
        "Confirm with the user whether the off-hours login was expected (e.g. travel or "
        "on-call maintenance); review source IP and subsequent session commands."
    )
    allowlist_exempt = True

    def __init__(
        self,
        enabled: bool = True,
        business_hours_start: str = "08:00",
        business_hours_end: str = "18:00",
        check_weekends: bool = False,
        quiet_gap_seconds: int = 300,
    ) -> None:
        """Initialize R005 with business-hours window and enable toggle."""
        self.enabled = enabled
        self.start_time: time = parse_hhmm(business_hours_start, "business_hours_start")
        self.end_time: time = parse_hhmm(business_hours_end, "business_hours_end")
        self.check_weekends = check_weekends
        self.quiet_gap = timedelta(seconds=quiet_gap_seconds)

    def _is_off_hours(self, ts: datetime) -> bool:
        """Return True if ``ts`` falls outside configured business hours."""
        if self.check_weekends and ts.weekday() >= 5:
            return True
        current_time = ts.time()
        if self.start_time <= self.end_time:
            return not (self.start_time <= current_time < self.end_time)
        # Overnight business shift (e.g. 22:00 to 06:00)
        return self.end_time <= current_time < self.start_time

    def evaluate(self, events: list[Event]) -> list[Alert]:
        """Scan time-sorted events for successful logins outside business hours."""
        if not self.enabled:
            return []

        active_alerts: dict[str, AlertAccumulator] = {}
        completed_alerts: list[AlertAccumulator] = []

        for idx, event in enumerate(events):
            if event.event_type != EVENT_LOGIN_SUCCESS:
                continue
            if not self._is_off_hours(event.timestamp):
                continue

            key = f"{event.source_ip}|{event.username}"
            active = active_alerts.get(key)
            if active is not None and (event.timestamp - active.last_seen) > self.quiet_gap:
                completed_alerts.append(active)
                active = None

            if active is None:
                user_label = event.username or "unknown"
                ip_label = event.source_ip or "local"
                active = AlertAccumulator(
                    rule_id=self.id,
                    title=f"Off-hours login by {user_label} from {ip_label}",
                    severity="low",
                    mitre_technique=self.mitre_technique,
                    source_ip=event.source_ip,
                    recommended_action=self.recommended_action,
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                )
                active_alerts[key] = active

            active.add_event(idx, event)

        completed_alerts.extend(active_alerts.values())
        return [acc.to_alert() for acc in completed_alerts]
