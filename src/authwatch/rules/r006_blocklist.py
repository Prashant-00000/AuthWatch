"""R006: Known-bad IP blocklist match rule."""

from __future__ import annotations

import ipaddress
from datetime import timedelta
from pathlib import Path

from authwatch.config import IPNetwork
from authwatch.models import EVENT_LOGIN_SUCCESS, Alert, Event
from authwatch.rules.base import AlertAccumulator, DetectionRule


def load_blocklist(path: Path | str) -> tuple[IPNetwork, ...]:
    """Load IPs and CIDR ranges from a newline-delimited blocklist file.

    Blank lines and ``#`` comments (full-line or inline) are ignored.

    Args:
        path: Path to the blocklist text file.

    Returns:
        Tuple of parsed ``IPv4Network`` / ``IPv6Network`` objects.

    Raises:
        FileNotFoundError: If ``path`` does not exist.
        ValueError: If any non-comment entry is not a valid IP or CIDR.
    """
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Blocklist file not found: {file_path}")

    networks: list[IPNetwork] = []
    with file_path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            cleaned = raw_line.split("#", 1)[0].strip()
            if not cleaned:
                continue
            try:
                networks.append(ipaddress.ip_network(cleaned, strict=False))
            except ValueError as exc:
                raise ValueError(
                    f"Invalid blocklist IP/CIDR on line {line_no} of {file_path}: {cleaned!r}"
                ) from exc
    return tuple(networks)


class BlocklistRule(DetectionRule):
    """Detect authentication activity originating from a user-supplied blocklist."""

    id = "R006"
    name = "Known-Bad IP Blocklist Match"
    mitre_technique = "T1078"
    recommended_action = (
        "Immediately block the listed IP at perimeter controls, check whether any login "
        "succeeded, and reset credentials for all targeted accounts."
    )
    allowlist_exempt = False

    def __init__(
        self,
        blocklist_networks: tuple[IPNetwork, ...] = (),
        quiet_gap_seconds: int = 300,
    ) -> None:
        """Initialize R006 with parsed blocklist networks and alert merge gap."""
        self.blocklist_networks = blocklist_networks
        self.quiet_gap = timedelta(seconds=quiet_gap_seconds)

    def _is_blocked(self, ip_str: str) -> bool:
        """Return True if ``ip_str`` matches any network in the blocklist."""
        if not ip_str or not self.blocklist_networks:
            return False
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(addr in net for net in self.blocklist_networks)

    def evaluate(self, events: list[Event]) -> list[Alert]:
        """Scan time-sorted events for source IPs present in the blocklist."""
        if not self.blocklist_networks:
            return []

        active_alerts: dict[str, AlertAccumulator] = {}
        completed_alerts: list[AlertAccumulator] = []

        for idx, event in enumerate(events):
            if not self._is_blocked(event.source_ip):
                continue

            key = event.source_ip
            active = active_alerts.get(key)
            if active is not None and (event.timestamp - active.last_seen) > self.quiet_gap:
                completed_alerts.append(active)
                active = None

            if active is None:
                active = AlertAccumulator(
                    rule_id=self.id,
                    title=f"Activity from blocklisted IP {event.source_ip}",
                    severity="high",
                    mitre_technique=self.mitre_technique,
                    source_ip=event.source_ip,
                    recommended_action=self.recommended_action,
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                )
                active_alerts[key] = active

            active.add_event(idx, event)
            if event.event_type == EVENT_LOGIN_SUCCESS:
                active.severity = "critical"

        completed_alerts.extend(active_alerts.values())
        return [acc.to_alert() for acc in completed_alerts]
