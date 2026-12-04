"""Deterministic synthetic authentication log generator using RFC 5737 IPs."""

from __future__ import annotations

import csv
import json
import random
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

# RFC 5737 documentation-only IP ranges (never real/routable IPs).
NAT_OFFICE_IP = "192.0.2.10"
NORMAL_USER_IPS = [f"198.51.100.{i}" for i in range(10, 35)]
OFF_HOURS_IP = "198.51.100.77"
ATTACKER_IPS = {
    "brute_force": "203.0.113.10",
    "password_spray": "203.0.113.25",
    "compromise": "203.0.113.42",
}

FAKE_USERS = [
    "alice",
    "bob",
    "carol",
    "dave",
    "erin",
    "frank",
    "grace",
    "heidi",
    "ivan",
    "judy",
    "mallory",
    "niaj",
    "olivia",
    "peggy",
    "rupert",
]


@dataclass(slots=True)
class GenerationSummary:
    """Metadata returned by ``generate_dataset``."""

    linux_log_path: Path
    windows_csv_path: Path
    labels_path: Path
    linux_lines: int
    windows_rows: int
    scenario_count: int


@dataclass(slots=True)
class _RawRecord:
    """Internal sortable event record used before formatting into Linux/Windows logs."""

    timestamp: datetime
    host: str
    source_ip: str
    username: str
    action: str  # login_failure | login_success | account_created | group_member_added
    group: str = ""
    auth_method: str = "password"
    invalid_user: bool = False
    logon_type: str = "10"


def _format_syslog_ts(ts: datetime) -> str:
    """Format a datetime as a cross-platform BSD syslog timestamp ('Mar 10 10:15:00')."""
    return f"{ts.strftime('%b')} {ts.day:2d} {ts.strftime('%H:%M:%S')}"


def _format_linux_record(rec: _RawRecord, rng: random.Random) -> str:
    """Format an internal record into a BSD syslog auth.log line."""
    ts_str = _format_syslog_ts(rec.timestamp)
    pid = rng.randint(1000, 9999)
    port = rng.randint(40000, 65000)

    if rec.action == "login_failure":
        prefix = "invalid user " if rec.invalid_user else ""
        return (
            f"{ts_str} {rec.host} sshd[{pid}]: "
            f"Failed password for {prefix}{rec.username} "
            f"from {rec.source_ip} port {port} ssh2"
        )
    if rec.action == "login_success":
        return (
            f"{ts_str} {rec.host} sshd[{pid}]: "
            f"Accepted {rec.auth_method} for {rec.username} "
            f"from {rec.source_ip} port {port} ssh2"
        )
    if rec.action == "account_created":
        uid = rng.randint(1100, 1999)
        return (
            f"{ts_str} {rec.host} useradd[{pid}]: "
            f"new user: name={rec.username}, UID={uid}, GID={uid}, "
            f"home=/home/{rec.username}, shell=/bin/bash"
        )
    if rec.action == "group_member_added":
        return (
            f"{ts_str} {rec.host} usermod[{pid}]: "
            f"add '{rec.username}' to group '{rec.group}'"
        )
    raise ValueError(f"Unsupported synthetic action: {rec.action}")


def _format_windows_row(rec: _RawRecord) -> dict[str, str]:
    """Format an internal record into a Windows Security CSV row dictionary."""
    event_id_map = {
        "login_failure": "4625",
        "login_success": "4624",
        "account_created": "4720",
        "group_member_added": "4732",
    }
    event_id = event_id_map[rec.action]
    ip_val = rec.source_ip if rec.source_ip else "-"
    target_user = rec.group if rec.action == "group_member_added" else f"CORP\\{rec.username}"
    member_name = (
        f"CN={rec.username},CN=Users,DC=corp,DC=example"
        if rec.action == "group_member_added"
        else ""
    )
    return {
        "TimeCreated": rec.timestamp.isoformat(timespec="seconds") + "Z",
        "EventID": event_id,
        "TargetUserName": target_user,
        "IpAddress": ip_val,
        "LogonType": rec.logon_type,
        "Computer": rec.host,
        "GroupName": rec.group,
        "MemberName": member_name,
    }


def _build_platform_scenario(
    platform: str,
    base_day: datetime,
    rng: random.Random,
) -> tuple[list[_RawRecord], list[dict[str, str]]]:
    """Build benign noise + 5 labeled attack scenarios for one log platform."""
    host = "bastion01" if platform == "linux" else "DC01"
    priv_group = "sudo" if platform == "linux" else "Administrators"
    non_priv_group = "developers" if platform == "linux" else "RemoteUsers"
    records: list[_RawRecord] = []
    labels: list[dict[str, str]] = []

    # 1. Benign normal logins during business hours (08:30 - 17:15)
    for idx in range(20):
        user = rng.choice(FAKE_USERS)
        ip = rng.choice(NORMAL_USER_IPS)
        ts = base_day + timedelta(hours=8, minutes=30 + idx * 24, seconds=rng.randint(0, 50))
        records.append(
            _RawRecord(
                timestamp=ts,
                host=host,
                source_ip=ip,
                username=user,
                action="login_success",
                auth_method="publickey" if platform == "linux" else "password",
                logon_type="10",
            )
        )

    # 2. Benign typos (1-3 failures followed quickly by success) -> must NOT alert
    for typo_idx in range(4):
        user = FAKE_USERS[typo_idx]
        ip = NORMAL_USER_IPS[typo_idx]
        t0 = base_day + timedelta(hours=9 + typo_idx * 2, minutes=10)
        fail_count = rng.randint(1, 3)
        for step in range(fail_count):
            records.append(
                _RawRecord(
                    timestamp=t0 + timedelta(seconds=step * 8),
                    host=host,
                    source_ip=ip,
                    username=user,
                    action="login_failure",
                    logon_type="10",
                )
            )
        records.append(
            _RawRecord(
                timestamp=t0 + timedelta(seconds=fail_count * 8 + 5),
                host=host,
                source_ip=ip,
                username=user,
                action="login_success",
                logon_type="10",
            )
        )

    # 3. Busy NAT / office IP with many legitimate users + 2 spaced typos (below R001/R002)
    for nat_idx in range(14):
        user = FAKE_USERS[nat_idx % len(FAKE_USERS)]
        ts = base_day + timedelta(hours=9, minutes=5 + nat_idx * 30, seconds=rng.randint(1, 40))
        records.append(
            _RawRecord(
                timestamp=ts,
                host=host,
                source_ip=NAT_OFFICE_IP,
                username=user,
                action="login_success",
                logon_type="3",
            )
        )
    # Two users behind NAT make 2 typos separated by > 10 minutes (neither R001 nor R002 fires)
    for idx, nat_user in enumerate(("erin", "frank")):
        nat_typo_t = base_day + timedelta(hours=11, minutes=idx * 20)
        records.append(
            _RawRecord(
                timestamp=nat_typo_t,
                host=host,
                source_ip=NAT_OFFICE_IP,
                username=nat_user,
                action="login_failure",
                logon_type="3",
            )
        )
        records.append(
            _RawRecord(
                timestamp=nat_typo_t + timedelta(seconds=12),
                host=host,
                source_ip=NAT_OFFICE_IP,
                username=nat_user,
                action="login_success",
                logon_type="3",
            )
        )

    # Non-privileged group add (must NOT trigger R004)
    records.append(
        _RawRecord(
            timestamp=base_day + timedelta(hours=15, minutes=45),
            host=host,
            source_ip="",
            username="carol",
            action="group_member_added",
            group=non_priv_group,
            logon_type="2",
        )
    )

    # --- Injected Attack Scenarios ---

    # Attack A: R001 Brute Force burst (12 failures, 1 user, within 40s during business hours)
    bf_start = base_day + timedelta(hours=10, minutes=15)
    bf_ip = ATTACKER_IPS["brute_force"]
    bf_count = 12
    for i in range(bf_count):
        ts = bf_start + timedelta(seconds=i * 3)
        records.append(
            _RawRecord(
                timestamp=ts,
                host=host,
                source_ip=bf_ip,
                username="admin",
                action="login_failure",
                invalid_user=(platform == "linux"),
                logon_type="3",
            )
        )
    labels.append(
        {
            "id": f"{platform}-bf-1",
            "format": platform,
            "scenario_type": "brute_force",
            "expected_rule": "R001",
            "source_ip": bf_ip,
            "start_time": bf_start.isoformat(),
            "end_time": (bf_start + timedelta(seconds=(bf_count - 1) * 3)).isoformat(),
        }
    )

    # Attack B: R002 Password Spray (4 distinct users, spaced 75s apart so R001 < 5 per 120s)
    spray_start = base_day + timedelta(hours=11, minutes=30)
    spray_ip = ATTACKER_IPS["password_spray"]
    spray_users = ["alice", "bob", "carol", "dave"]
    for i, spray_user in enumerate(spray_users):
        ts = spray_start + timedelta(seconds=i * 75)
        records.append(
            _RawRecord(
                timestamp=ts,
                host=host,
                source_ip=spray_ip,
                username=spray_user,
                action="login_failure",
                logon_type="3",
            )
        )
    labels.append(
        {
            "id": f"{platform}-spray-1",
            "format": platform,
            "scenario_type": "password_spray",
            "expected_rule": "R002",
            "source_ip": spray_ip,
            "start_time": spray_start.isoformat(),
            "end_time": (spray_start + timedelta(seconds=(len(spray_users) - 1) * 75)).isoformat(),
        }
    )

    # Attack C: R003 Compromise after failures (5 failures spaced 125s apart + success at +510s)
    comp_start = base_day + timedelta(hours=13, minutes=0)
    comp_ip = ATTACKER_IPS["compromise"]
    for i in range(5):
        records.append(
            _RawRecord(
                timestamp=comp_start + timedelta(seconds=i * 125),
                host=host,
                source_ip=comp_ip,
                username="deploy",
                action="login_failure",
                logon_type="10",
            )
        )
    comp_end = comp_start + timedelta(seconds=510)
    records.append(
        _RawRecord(
            timestamp=comp_end,
            host=host,
            source_ip=comp_ip,
            username="deploy",
            action="login_success",
            logon_type="10",
        )
    )
    labels.append(
        {
            "id": f"{platform}-comp-1",
            "format": platform,
            "scenario_type": "success_after_failures",
            "expected_rule": "R003",
            "source_ip": comp_ip,
            "start_time": comp_start.isoformat(),
            "end_time": comp_end.isoformat(),
        }
    )

    # Attack D: R004 Account creation + privileged group add
    priv_start = base_day + timedelta(hours=14, minutes=30)
    priv_end = priv_start + timedelta(seconds=15)
    records.append(
        _RawRecord(
            timestamp=priv_start,
            host=host,
            source_ip="",
            username="svc_temp",
            action="account_created",
            logon_type="2",
        )
    )
    records.append(
        _RawRecord(
            timestamp=priv_end,
            host=host,
            source_ip="",
            username="svc_temp",
            action="group_member_added",
            group=priv_group,
            logon_type="2",
        )
    )
    labels.append(
        {
            "id": f"{platform}-priv-1",
            "format": platform,
            "scenario_type": "privileged_group_add",
            "expected_rule": "R004",
            "source_ip": "",
            "start_time": priv_start.isoformat(),
            "end_time": priv_end.isoformat(),
        }
    )

    # Attack E: R005 Off-hours login (02:15 AM)
    off_ts = base_day + timedelta(hours=2, minutes=15, seconds=rng.randint(0, 30))
    records.append(
        _RawRecord(
            timestamp=off_ts,
            host=host,
            source_ip=OFF_HOURS_IP,
            username="ops_lead",
            action="login_success",
            logon_type="10",
        )
    )
    labels.append(
        {
            "id": f"{platform}-offhours-1",
            "format": platform,
            "scenario_type": "off_hours_login",
            "expected_rule": "R005",
            "source_ip": OFF_HOURS_IP,
            "start_time": off_ts.isoformat(),
            "end_time": off_ts.isoformat(),
        }
    )

    records.sort(key=lambda r: r.timestamp)
    return records, labels


def generate_dataset(
    out_dir: Path | str,
    seed: int = 42,
    year: int = 2026,
) -> GenerationSummary:
    """Generate deterministic Linux and Windows synthetic logs plus ``labels.json``.

    Uses only RFC 5737 documentation IPs (``192.0.2.0/24``, ``198.51.100.0/24``,
    ``203.0.113.0/24``) and synthetic usernames.

    Args:
        out_dir: Directory where ``auth.log``, ``windows_security.csv``, and
            ``labels.json`` will be written.
        seed: Random seed for reproducible output.
        year: Reference calendar year for generated timestamps.

    Returns:
        ``GenerationSummary`` describing the written files.
    """
    rng = random.Random(seed)
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    base_day = datetime(year, 3, 10, 0, 0, 0)  # Tuesday

    linux_records, linux_labels = _build_platform_scenario("linux", base_day, rng)
    windows_records, windows_labels = _build_platform_scenario("windows", base_day, rng)

    linux_lines = [_format_linux_record(rec, rng) for rec in linux_records]
    # Include a few realistic non-auth/malformed lines to exercise skipped-line handling
    cron_ts = _format_syslog_ts(base_day.replace(hour=8, minute=45, second=0))
    linux_lines.insert(5, f"{cron_ts} bastion01 cron[900]: (root) CMD (run-parts)")
    linux_lines.append("TRUNCATED_SYSLOG_LINE_CORRUPTED")

    linux_path = target_dir / "auth.log"
    linux_path.write_text("\n".join(linux_lines) + "\n", encoding="utf-8")

    windows_path = target_dir / "windows_security.csv"
    fieldnames = [
        "TimeCreated",
        "EventID",
        "TargetUserName",
        "IpAddress",
        "LogonType",
        "Computer",
        "GroupName",
        "MemberName",
    ]
    with windows_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for rec in windows_records:
            writer.writerow(_format_windows_row(rec))
        # Append one malformed row to exercise skipped-line counting
        fh.write("INVALID_TIMESTAMP,4625,alice,192.0.2.99,3,DC01,,\n")

    all_labels = linux_labels + windows_labels
    labels_payload = {
        "seed": seed,
        "year": year,
        "note": "Synthetic ground truth using RFC 5737 documentation IPs only.",
        "scenarios": all_labels,
    }
    labels_path = target_dir / "labels.json"
    labels_path.write_text(json.dumps(labels_payload, indent=2) + "\n", encoding="utf-8")

    return GenerationSummary(
        linux_log_path=linux_path,
        windows_csv_path=windows_path,
        labels_path=labels_path,
        linux_lines=len(linux_lines),
        windows_rows=len(windows_records) + 1,
        scenario_count=len(all_labels),
    )
