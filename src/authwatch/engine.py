"""Detection engine orchestrating rules, allowlists, and alert ordering."""

from __future__ import annotations

import ipaddress
from pathlib import Path

from authwatch.config import AuthWatchConfig, IPNetwork
from authwatch.models import SEVERITY_ORDER, Alert, Event
from authwatch.rules import (
    BlocklistRule,
    BruteForceRule,
    DetectionRule,
    OffHoursLoginRule,
    PasswordSprayRule,
    PrivilegedChangeRule,
    SuccessAfterFailuresRule,
    load_blocklist,
)


def is_ip_allowlisted(ip_str: str, networks: tuple[IPNetwork, ...]) -> bool:
    """Return True if ``ip_str`` is a valid IP falling inside any allowlisted CIDR."""
    if not ip_str or not networks:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def build_rules(
    config: AuthWatchConfig,
    blocklist_path: Path | str | None = None,
) -> list[DetectionRule]:
    """Instantiate configured detection rules in rule-ID order.

    Args:
        config: Validated ``AuthWatchConfig``.
        blocklist_path: Optional path to a known-bad IP blocklist for R006.

    Returns:
        List of configured ``DetectionRule`` instances.
    """
    quiet_gap = config.engine.quiet_gap_seconds
    rules: list[DetectionRule] = [
        BruteForceRule(
            threshold=config.rules.r001_brute_force.threshold,
            window_seconds=config.rules.r001_brute_force.window_seconds,
            quiet_gap_seconds=quiet_gap,
        ),
        PasswordSprayRule(
            threshold=config.rules.r002_password_spray.threshold,
            window_seconds=config.rules.r002_password_spray.window_seconds,
            quiet_gap_seconds=quiet_gap,
        ),
        SuccessAfterFailuresRule(
            threshold=config.rules.r003_success_after_failures.threshold,
            window_seconds=config.rules.r003_success_after_failures.window_seconds,
            quiet_gap_seconds=quiet_gap,
        ),
        PrivilegedChangeRule(
            privileged_groups=config.rules.r004_privileged_change.privileged_groups,
            quiet_gap_seconds=quiet_gap,
        ),
        OffHoursLoginRule(
            enabled=config.rules.r005_off_hours.enabled,
            business_hours_start=config.rules.r005_off_hours.business_hours_start,
            business_hours_end=config.rules.r005_off_hours.business_hours_end,
            check_weekends=config.rules.r005_off_hours.check_weekends,
            quiet_gap_seconds=quiet_gap,
        ),
    ]
    if blocklist_path is not None:
        blocklist_networks = load_blocklist(blocklist_path)
        rules.append(
            BlocklistRule(
                blocklist_networks=blocklist_networks,
                quiet_gap_seconds=quiet_gap,
            )
        )
    return rules


class DetectionEngine:
    """Runs configured detection rules over normalized events."""

    def __init__(
        self,
        config: AuthWatchConfig | None = None,
        rules: list[DetectionRule] | None = None,
        blocklist_path: Path | str | None = None,
    ) -> None:
        """Initialize the engine with configuration, optional blocklist, or custom rules."""
        self.config = config if config is not None else AuthWatchConfig()
        self.config.validate()
        self.allowlist_networks = self.config.engine.allowlist_networks()
        self.rules = (
            rules
            if rules is not None
            else build_rules(self.config, blocklist_path=blocklist_path)
        )

    def run(
        self,
        events: list[Event],
        min_severity: str | None = None,
    ) -> list[Alert]:
        """Sort events chronologically, evaluate all rules, and assign alert IDs.

        Args:
            events: Normalized ``Event`` instances (need not be pre-sorted).
            min_severity: Optional minimum severity filter (``low``, ``medium``,
                ``high``, or ``critical``).

        Returns:
            Chronologically sorted list of ``Alert`` objects with sequential IDs.
        """
        sorted_events = sorted(events, key=lambda e: e.timestamp)
        filtered_events: list[Event] | None = None

        raw_alerts: list[Alert] = []
        for rule in self.rules:
            if rule.allowlist_exempt and self.allowlist_networks:
                if filtered_events is None:
                    filtered_events = [
                        ev
                        for ev in sorted_events
                        if not is_ip_allowlisted(ev.source_ip, self.allowlist_networks)
                    ]
                rule_events = filtered_events
            else:
                rule_events = sorted_events
            raw_alerts.extend(rule.evaluate(rule_events))

        if min_severity is not None:
            normalized = min_severity.strip().lower()
            if normalized not in SEVERITY_ORDER:
                raise ValueError(
                    f"Unsupported severity {min_severity!r}; "
                    f"expected one of {tuple(SEVERITY_ORDER)}"
                )
            min_rank = SEVERITY_ORDER[normalized]
            raw_alerts = [
                a for a in raw_alerts if SEVERITY_ORDER.get(a.severity, 0) >= min_rank
            ]

        raw_alerts.sort(key=lambda a: (a.first_seen, a.rule_id, a.source_ip))
        for idx, alert in enumerate(raw_alerts, start=1):
            alert.id = f"ALT-{idx:04d}"

        return raw_alerts
