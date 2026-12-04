# authwatch

`authwatch` is a lightweight, zero-dependency Python 3.11+ CLI tool designed for SOC and MDR triage workflows that parses Linux `auth.log` and Windows Security CSV exports into normalized authentication events, detects credential-based attacks and privilege changes with sliding-window rules mapped to MITRE ATT&CK, and generates JSON, CSV, and Markdown incident reports alongside an evaluation harness for precision/recall testing.

## Quick Start

### 1. Install

Requires Python 3.11 or newer. Core execution uses only the Python standard library; `pytest` and `ruff` are optional dev dependencies.

```bash
python -m venv .venv
# Linux / macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1

pip install -e ".[dev]"
```

### 2. Generate Synthetic Logs & Ground-Truth Labels

All synthetic data uses only RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and fictional usernames.

```bash
python -m authwatch generate --out data/ --seed 42
```

### 3. Analyze Logs

Linux `auth.log`:

```bash
python -m authwatch analyze \
  --input data/auth.log \
  --format linux \
  --year 2026 \
  --out reports/linux/
```

Windows Security CSV (with optional TOML config, blocklist, and severity filter):

```bash
python -m authwatch analyze \
  --input data/windows_security.csv \
  --format windows \
  --config config.example.toml \
  --blocklist ips.txt \
  --min-severity medium \
  --out reports/windows/
```

### 4. Evaluate Against Labels

```bash
python -m authwatch evaluate \
  --alerts reports/linux/alerts.json \
  --labels data/labels.json
```

## Architecture

```text
+--------------------+     +-------------------+     +--------------------+
| Raw Logs           |     | Parsers           |     | Normalized Events  |
| - Linux auth.log   | --> | - linux.py        | --> | Event(timestamp,   |
| - Windows Sec CSV  |     | - windows.py      |     |   host, source_ip, |
+--------------------+     | (skip malformed)  |     |   username, type)  |
                           +-------------------+     +--------------------+
                                                               |
                                                               v
+--------------------+     +-------------------+     +--------------------+
| Reports            |     | Alerts            |     | Detection Engine   |
| - alerts.json      | <-- | Merged bursts     | <-- | - Allowlist filter |
| - alerts.csv       |     | (quiet-gap merge, |     | - R001..R006 rules |
| - incident_report  |     |  <=10 evidence)   |     | - Deque windows    |
+--------------------+     +-------------------+     +--------------------+
```

## Supported Input Formats

### Linux `auth.log`

Handles BSD syslog (`MMM DD HH:MM:SS`, using `--year`, defaulting to the current year) and ISO-8601 syslog timestamps for:

- `Failed password for [invalid user] <user> from <ip> port <p> ssh2` -> `login_failure`
- `Invalid user <user> from <ip>` -> `login_failure`
- `Accepted password|publickey for <user> from <ip> port <p> ssh2` -> `login_success`
- `useradd: new user: name=<user>` -> `account_created`
- `usermod: add '<user>' to group '<group>'` -> `group_member_added`

### Windows Security CSV Schema

Expected header columns (case-insensitive, UTF-8 BOM tolerated, extra/missing optional columns tolerated):

| Column | Required | Description |
| --- | --- | --- |
| `TimeCreated` | Yes | Timestamp in ISO-8601 or common US/Windows Event Viewer formats (`2026-03-10T10:15:00Z`, `03/10/2026 10:15:00 AM`). |
| `EventID` | Yes | Supported IDs: `4625` (`login_failure`), `4624` (`login_success`), `4720` (`account_created`), `4732` (`group_member_added`). |
| `TargetUserName` | Recommended | Target account (strips optional `DOMAIN\` prefix); for `4732`, may hold the group name if `GroupName` is omitted. |
| `IpAddress` | Recommended | Source IPv4/IPv6 address (`-` or empty for local actions). |
| `LogonType` | Optional | Windows logon type stored in event metadata. |
| `Computer` | Optional | Hostname/DC name (defaults to `unknown` if omitted). |
| `GroupName` | Optional | Target group for `4732` events. |
| `MemberName` | Optional | Added account for `4732` events (supports `CN=user,...`, `DOMAIN\user`, or plain username). |

Malformed rows, invalid timestamps, invalid IPs, and unsupported event IDs are counted as skipped without crashing and reported in both the console summary and output reports.

## Detection Rules

| Rule ID | Detects | MITRE ATT&CK | Default Threshold | Severity | Why This Threshold Was Chosen |
| --- | --- | --- | --- | --- | --- |
| `R001` | Brute force login burst from one IP | `T1110.001` | `>= 5` failures in `120s` (quiet gap `300s`) | `medium` (`high` at `>= 2x` threshold) | A human rarely fails 5+ times in 2 minutes before backing off or contacting IT, while automated SSH/RDP scripts easily exceed this rate. |
| `R002` | Password spraying across distinct accounts | `T1110.003` | `>= 4` distinct usernames from one IP in `300s` | `high` | Low-and-slow spraying sends 1-2 guesses per user to dodge per-account lockout; 4+ unique failing accounts from one IP within 5 minutes signals enumeration/spraying. |
| `R003` | Successful login after repeated failures | `T1110` / `T1078` | `>= 5` failures for same `(IP, user)` within `600s` before success | `critical` | Credential guessing followed by a valid logon from the same IP is a direct indicator of successful brute force or credential stuffing. |
| `R004` | Privileged group change or new account created | `T1098` / `T1136.001` | Any `account_created` or add to `sudo`, `wheel`, `Administrators`, `Domain Admins` | `high` | Persistence via rogue accounts or privilege escalation happens infrequently in steady state and warrants immediate verification against change tickets. |
| `R005` | Successful login outside business hours | `T1078` | `login_success` outside `08:00`-`18:00` (toggleable in config) | `low` | Weak standalone signal (legitimate on-call/remote work exists), so it stays `low` for triage correlation alongside higher-confidence alerts. |
| `R006` | Activity from user-supplied known-bad IP/CIDR | `T1078` | Disabled unless `--blocklist <file>` is supplied | `high` (`critical` on `login_success`) | Known hostile infrastructure contacting auth endpoints is high-priority, escalating to `critical` if authentication succeeded. |

## False Positives and Tuning

Authentication telemetry is noisy by nature. `authwatch` addresses common SOC false-positive sources through configuration in `config.example.toml`:

- **Human typos:** Users commonly mistype a password 1-3 times before succeeding. `R001` and `R003` default to `>= 5` failures so 1-3 typos followed by a login do not alert.
- **Busy office / NAT gateway IPs:** Many employees share one egress IP (`192.0.2.10` in the synthetic dataset). Normal successful logins never trigger `R001`/`R002`, and occasional spaced typos stay below `4` distinct failing users in `300s`. However, a large office NAT during a Monday-morning password rotation or expired-SSO storm *can* trip `R002`. Raise `r002_password_spray.threshold` / shorten `window_seconds`, or add known corporate NAT/scanner CIDRs selectively.
- **Allowlist (`[engine].allowlist`):** Accepts IP addresses and CIDRs (such as internal vulnerability scanners or bastion jump hosts) and suppresses `R001`, `R002`, and `R005` for those IPs while intentionally keeping `R003` (compromise after failures), `R004`, and `R006` active.
- **Alert merging (`quiet_gap_seconds`):** Continuing bursts from the same rule and IP merge into a single alert (extending `last_seen` and capping evidence at 10 raw lines plus `"+N more"`), preventing alert-per-line flooding.

## Evaluation Results (Synthetic Dataset)

The numbers below come directly from running `authwatch` on the committed synthetic dataset (`python -m authwatch generate --out data/ --seed 42`):

> **Caveat:** These metrics are measured on synthetic data generated by `authwatch` itself using RFC 5737 IPs and scripted attack/noise templates. They verify rule logic and regression stability, **not** real-world detection accuracy on live enterprise telemetry.

### Linux (`data/auth.log`: 78 lines, 76 parsed, 2 skipped)

- **Alerts emitted:** 5 (`critical=1`, `high=3`, `medium=0`, `low=1`) — see [examples/reports/incident_report.md](examples/reports/incident_report.md)
- **Evaluation (`evaluate --alerts examples/reports/alerts.json --labels data/labels.json`):**

| Rule | TP | FP | FN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| `R001` | 1 | 0 | 0 | 100.0% | 100.0% |
| `R002` | 1 | 0 | 0 | 100.0% | 100.0% |
| `R003` | 1 | 0 | 0 | 100.0% | 100.0% |
| `R004` | 1 | 0 | 0 | 100.0% | 100.0% |
| `R005` | 1 | 0 | 0 | 100.0% | 100.0% |
| **OVERALL** | **5** | **0** | **0** | **100.0%** | **100.0%** |

False Positives: None. False Negatives: None.

### Windows (`data/windows_security.csv`: 80 rows, 79 parsed, 1 skipped)

- **Alerts emitted:** 5 (`critical=1`, `high=3`, `medium=0`, `low=1`) — see [examples/reports/windows/incident_report.md](examples/reports/windows/incident_report.md)
- **Evaluation (`evaluate --alerts examples/reports/windows/alerts.json --labels data/labels.json`):**

| Rule | TP | FP | FN | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| `R001` | 1 | 0 | 0 | 100.0% | 100.0% |
| `R002` | 1 | 0 | 0 | 100.0% | 100.0% |
| `R003` | 1 | 0 | 0 | 100.0% | 100.0% |
| `R004` | 1 | 0 | 0 | 100.0% | 100.0% |
| `R005` | 1 | 0 | 0 | 100.0% | 100.0% |
| **OVERALL** | **5** | **0** | **0** | **100.0%** | **100.0%** |

False Positives: None. False Negatives: None.

## Limitations

- **Rule-based only:** Detection relies solely on fixed sliding-window thresholds and static lists; there is no per-user behavioral baselining, peer-group anomaly scoring, or machine learning.
- **Synthetic evaluation:** Precision/recall numbers reflect controlled synthetic scenarios and cannot predict false-positive rates in production networks.
- **No real-time streaming:** `authwatch` processes static log files in batch mode; it does not tail live logs, listen on syslog ports, or subscribe to Windows Event Forwarding.
- **Limited enrichment:** Aside from matching user-supplied `--blocklist` IPs/CIDRs (`R006`), `authwatch` performs no GeoIP, ASN, WHOIS, or external threat-intelligence lookups.
- **Real Windows CSV exports vary:** Event Viewer, `Get-WinEvent | Export-Csv`, and SIEM CSV exports often differ in column naming (`IpAddress` vs `Source Network Address` or nested XML `Message` text). Unmapped formats will have missing fields or skipped rows unless normalized to the expected CSV columns first.
- **No cross-source correlation or year inference:** Linux BSD syslog omits the calendar year (relying on `--year`), and each `analyze` invocation inspects one file without correlating an attacker across Linux and Windows hosts simultaneously.

## Optional LLM Triage Summary Layer (`--llm-summary`)

`analyze --llm-summary` is an **optional post-detection summary layer** (off by default). When enabled, it reads an API key from `AUTHWATCH_LLM_API_KEY` or `OPENAI_API_KEY` (never hardcoded) and sends each alert's structured summary fields (excluding raw log lines) to an OpenAI-compatible chat-completions endpoint (`AUTHWATCH_LLM_URL`, `AUTHWATCH_LLM_MODEL`) to append a short plain-English triage note to `incident_report.md`.

- `authwatch` runs completely offline without `--llm-summary`.
- Enabling `--llm-summary` never alters detection rules, alert counts, severities, `alerts.json`, or `alerts.csv`.

```bash
export AUTHWATCH_LLM_API_KEY="your-key-here"
python -m authwatch analyze --input data/auth.log --format linux --year 2026 --llm-summary
```

## Development

```bash
ruff check .
pytest
```
#   A u t h W a t c h  
 