"""R003: Successful login after repeated failures (MITRE ATT&CK T1110 / T1078)."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta

from authwatch.models import EVENT_LOGIN_FAILURE, EVENT_LOGIN_SUCCESS, Alert, Event
from authwatch.rules.base import AlertAccumulator, DetectionRule, merge_window_trigger


class SuccessAfterFailuresRule(DetectionRule):
    """Detect a successful login following >= K failures for the same IP and user."""

    id = "R003"
    name = "Success After Repeated Failures"
    mitre_technique = "T1110 / T1078"
    recommended_action = (
        "Treat as potential account compromise: terminate active sessions for the user, "
        "force an immediate password reset, inspect post-login activity, and block the source IP."
    )
    allowlist_exempt = False

    def __init__(
        self,
        threshold: int = 5,
        window_seconds: int = 600,
        quiet_gap_seconds: int = 300,
    ) -> None:
        """Initialize R003 with prior failure threshold, window, and merge gap."""
        self.threshold = threshold
        self.window = timedelta(seconds=window_seconds)
        self.quiet_gap = timedelta(seconds=quiet_gap_seconds)

    def _severity_for_count(self, _event_count: int) -> str:
        """Successful authentication after brute force is always critical."""
        return "critical"

    def evaluate(self, events: list[Event]) -> list[Alert]:
        """Scan time-sorted events for login_success preceded by >= K failures."""
        failures_by_actor: dict[tuple[str, str], deque[tuple[int, Event]]] = defaultdict(deque)
        active_alerts: dict[str, AlertAccumulator] = {}
        completed_alerts: list[AlertAccumulator] = []

        for idx, event in enumerate(events):
            if not event.source_ip or not event.username:
                continue

            actor = (event.source_ip, event.username)
            if event.event_type == EVENT_LOGIN_FAILURE:
                dq = failures_by_actor[actor]
                dq.append((idx, event))
                while dq and (event.timestamp - dq[0][1].timestamp) > self.window:
                    dq.popleft()
            elif event.event_type == EVENT_LOGIN_SUCCESS:
                dq = failures_by_actor.get(actor)
                if not dq:
                    continue
                while dq and (event.timestamp - dq[0][1].timestamp) > self.window:
                    dq.popleft()
                if len(dq) >= self.threshold:
                    trigger_items = list(dq) + [(idx, event)]
                    merge_window_trigger(
                        active_alerts=active_alerts,
                        completed_alerts=completed_alerts,
                        key=f"{event.source_ip}|{event.username}",
                        window_items=trigger_items,
                        quiet_gap=self.quiet_gap,
                        rule_id=self.id,
                        title=(
                            f"Possible compromise: {event.username} logged in from "
                            f"{event.source_ip} after failures"
                        ),
                        mitre_technique=self.mitre_technique,
                        recommended_action=self.recommended_action,
                        severity_fn=self._severity_for_count,
                        source_ip=event.source_ip,
                    )
                    dq.clear()

        completed_alerts.extend(active_alerts.values())
        return [acc.to_alert() for acc in completed_alerts]
