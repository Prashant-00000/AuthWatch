"""Configuration loading and validation using Python's standard ``tomllib``."""

from __future__ import annotations

import ipaddress
import tomllib
from dataclasses import dataclass, field
from datetime import time
from pathlib import Path
from typing import Any

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

DEFAULT_PRIVILEGED_GROUPS: tuple[str, ...] = (
    "sudo",
    "wheel",
    "Administrators",
    "Domain Admins",
)


def parse_hhmm(value: str, field_name: str = "time") -> time:
    """Parse an ``HH:MM`` 24-hour time string into a ``datetime.time`` object.

    Args:
        value: Time string formatted as ``HH:MM``.
        field_name: Config field name used in validation error messages.

    Returns:
        Parsed ``datetime.time`` instance.

    Raises:
        ValueError: If ``value`` is not a valid ``HH:MM`` 24-hour string.
    """
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be an 'HH:MM' string, got {type(value).__name__}")
    parts = value.strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"{field_name} must be formatted as 'HH:MM', got {value!r}")
    try:
        hour = int(parts[0])
        minute = int(parts[1])
        return time(hour=hour, minute=minute)
    except ValueError as exc:
        raise ValueError(f"Invalid {field_name} value {value!r}: {exc}") from exc


def parse_allowlist(entries: list[str]) -> tuple[IPNetwork, ...]:
    """Validate and parse IP/CIDR allowlist strings into network objects.

    Args:
        entries: List of IP addresses or CIDR blocks (e.g. ``"198.51.100.10"``
            or ``"192.0.2.0/24"``).

    Returns:
        Tuple of parsed ``IPv4Network`` / ``IPv6Network`` objects.

    Raises:
        ValueError: If any entry is not a valid IP address or CIDR network.
    """
    networks: list[IPNetwork] = []
    for entry in entries:
        if not isinstance(entry, str) or not entry.strip():
            raise ValueError(f"Allowlist entries must be non-empty strings, got {entry!r}")
        try:
            networks.append(ipaddress.ip_network(entry.strip(), strict=False))
        except ValueError as exc:
            raise ValueError(f"Invalid allowlist IP/CIDR {entry!r}: {exc}") from exc
    return tuple(networks)


def _require_int(value: Any, field_name: str, minimum: int = 1) -> int:
    """Validate that a config value is an integer >= ``minimum`` (excluding bools)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer, got {value!r}")
    if value < minimum:
        raise ValueError(f"{field_name} must be >= {minimum}, got {value}")
    return value


@dataclass(slots=True)
class BruteForceConfig:
    """Configuration for R001 Brute Force detection."""

    threshold: int = 5
    window_seconds: int = 120


@dataclass(slots=True)
class PasswordSprayConfig:
    """Configuration for R002 Password Spraying detection."""

    threshold: int = 4
    window_seconds: int = 300


@dataclass(slots=True)
class SuccessAfterFailuresConfig:
    """Configuration for R003 Success After Failures detection."""

    threshold: int = 5
    window_seconds: int = 600


@dataclass(slots=True)
class PrivilegedChangeConfig:
    """Configuration for R004 Privileged Group Change & Account Creation detection."""

    privileged_groups: list[str] = field(default_factory=lambda: list(DEFAULT_PRIVILEGED_GROUPS))


@dataclass(slots=True)
class OffHoursConfig:
    """Configuration for R005 Off-Hours Login detection."""

    enabled: bool = True
    business_hours_start: str = "08:00"
    business_hours_end: str = "18:00"
    check_weekends: bool = False

    def start_time(self) -> time:
        """Return parsed business-hours start time."""
        return parse_hhmm(self.business_hours_start, "business_hours_start")

    def end_time(self) -> time:
        """Return parsed business-hours end time."""
        return parse_hhmm(self.business_hours_end, "business_hours_end")


@dataclass(slots=True)
class RulesConfig:
    """Container for per-rule configuration blocks."""

    r001_brute_force: BruteForceConfig = field(default_factory=BruteForceConfig)
    r002_password_spray: PasswordSprayConfig = field(default_factory=PasswordSprayConfig)
    r003_success_after_failures: SuccessAfterFailuresConfig = field(
        default_factory=SuccessAfterFailuresConfig
    )
    r004_privileged_change: PrivilegedChangeConfig = field(
        default_factory=PrivilegedChangeConfig
    )
    r005_off_hours: OffHoursConfig = field(default_factory=OffHoursConfig)


@dataclass(slots=True)
class EngineConfig:
    """Engine-wide settings such as alert merging quiet gap and allowlist."""

    quiet_gap_seconds: int = 300
    allowlist: list[str] = field(default_factory=list)

    def allowlist_networks(self) -> tuple[IPNetwork, ...]:
        """Parse and return allowlist entries as ``ipaddress`` network objects."""
        return parse_allowlist(self.allowlist)


@dataclass(slots=True)
class AuthWatchConfig:
    """Top-level configuration object for ``authwatch``."""

    engine: EngineConfig = field(default_factory=EngineConfig)
    rules: RulesConfig = field(default_factory=RulesConfig)

    def validate(self) -> None:
        """Validate all configuration fields and raise ``ValueError`` on invalid values."""
        _require_int(self.engine.quiet_gap_seconds, "engine.quiet_gap_seconds", minimum=0)
        parse_allowlist(self.engine.allowlist)

        _require_int(self.rules.r001_brute_force.threshold, "r001_brute_force.threshold", 1)
        _require_int(
            self.rules.r001_brute_force.window_seconds,
            "r001_brute_force.window_seconds",
            1,
        )

        _require_int(self.rules.r002_password_spray.threshold, "r002_password_spray.threshold", 1)
        _require_int(
            self.rules.r002_password_spray.window_seconds,
            "r002_password_spray.window_seconds",
            1,
        )

        _require_int(
            self.rules.r003_success_after_failures.threshold,
            "r003_success_after_failures.threshold",
            1,
        )
        _require_int(
            self.rules.r003_success_after_failures.window_seconds,
            "r003_success_after_failures.window_seconds",
            1,
        )

        if not isinstance(self.rules.r004_privileged_change.privileged_groups, list) or not all(
            isinstance(g, str) and g.strip()
            for g in self.rules.r004_privileged_change.privileged_groups
        ):
            raise ValueError("r004_privileged_change.privileged_groups must be a list of strings")

        if not isinstance(self.rules.r005_off_hours.enabled, bool):
            raise ValueError("r005_off_hours.enabled must be a boolean")
        if not isinstance(self.rules.r005_off_hours.check_weekends, bool):
            raise ValueError("r005_off_hours.check_weekends must be a boolean")
        self.rules.r005_off_hours.start_time()
        self.rules.r005_off_hours.end_time()


def load_config(path: Path | str | None = None) -> AuthWatchConfig:
    """Load configuration from a TOML file, falling back to sensible defaults.

    Args:
        path: Optional path to a TOML configuration file. If ``None``, default
            configuration values are returned.

    Returns:
        Validated ``AuthWatchConfig`` instance.

    Raises:
        FileNotFoundError: If ``path`` is provided but does not exist.
        ValueError: If the TOML file contains invalid types or out-of-range values.
    """
    config = AuthWatchConfig()
    if path is None:
        config.validate()
        return config

    config_path = Path(path)
    if not config_path.is_file():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    with config_path.open("rb") as fh:
        raw: dict[str, Any] = tomllib.load(fh)

    engine_raw = raw.get("engine", {})
    if not isinstance(engine_raw, dict):
        raise ValueError("[engine] section must be a table")
    if "quiet_gap_seconds" in engine_raw:
        config.engine.quiet_gap_seconds = engine_raw["quiet_gap_seconds"]
    if "allowlist" in engine_raw:
        allowlist = engine_raw["allowlist"]
        if not isinstance(allowlist, list):
            raise ValueError("engine.allowlist must be a list of IP/CIDR strings")
        config.engine.allowlist = list(allowlist)

    rules_raw = raw.get("rules", {})
    if not isinstance(rules_raw, dict):
        raise ValueError("[rules] section must be a table")

    r001 = rules_raw.get("r001_brute_force", {})
    if not isinstance(r001, dict):
        raise ValueError("[rules.r001_brute_force] must be a table")
    if "threshold" in r001:
        config.rules.r001_brute_force.threshold = r001["threshold"]
    if "window_seconds" in r001:
        config.rules.r001_brute_force.window_seconds = r001["window_seconds"]

    r002 = rules_raw.get("r002_password_spray", {})
    if not isinstance(r002, dict):
        raise ValueError("[rules.r002_password_spray] must be a table")
    if "threshold" in r002:
        config.rules.r002_password_spray.threshold = r002["threshold"]
    if "window_seconds" in r002:
        config.rules.r002_password_spray.window_seconds = r002["window_seconds"]

    r003 = rules_raw.get("r003_success_after_failures", {})
    if not isinstance(r003, dict):
        raise ValueError("[rules.r003_success_after_failures] must be a table")
    if "threshold" in r003:
        config.rules.r003_success_after_failures.threshold = r003["threshold"]
    if "window_seconds" in r003:
        config.rules.r003_success_after_failures.window_seconds = r003["window_seconds"]

    r004 = rules_raw.get("r004_privileged_change", {})
    if not isinstance(r004, dict):
        raise ValueError("[rules.r004_privileged_change] must be a table")
    if "privileged_groups" in r004:
        config.rules.r004_privileged_change.privileged_groups = list(r004["privileged_groups"])

    r005 = rules_raw.get("r005_off_hours", {})
    if not isinstance(r005, dict):
        raise ValueError("[rules.r005_off_hours] must be a table")
    if "enabled" in r005:
        config.rules.r005_off_hours.enabled = r005["enabled"]
    if "business_hours_start" in r005:
        config.rules.r005_off_hours.business_hours_start = r005["business_hours_start"]
    if "business_hours_end" in r005:
        config.rules.r005_off_hours.business_hours_end = r005["business_hours_end"]
    if "check_weekends" in r005:
        config.rules.r005_off_hours.check_weekends = r005["check_weekends"]

    config.validate()
    return config
