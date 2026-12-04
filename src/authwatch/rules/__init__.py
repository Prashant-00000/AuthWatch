"""Detection rule registry and exports."""

from __future__ import annotations

from authwatch.rules.base import DetectionRule
from authwatch.rules.r001_brute_force import BruteForceRule
from authwatch.rules.r002_password_spray import PasswordSprayRule
from authwatch.rules.r003_success_after_failures import SuccessAfterFailuresRule
from authwatch.rules.r004_privileged_change import PrivilegedChangeRule
from authwatch.rules.r005_off_hours import OffHoursLoginRule
from authwatch.rules.r006_blocklist import BlocklistRule, load_blocklist

__all__ = [
    "BlocklistRule",
    "BruteForceRule",
    "DetectionRule",
    "OffHoursLoginRule",
    "PasswordSprayRule",
    "PrivilegedChangeRule",
    "SuccessAfterFailuresRule",
    "load_blocklist",
]
