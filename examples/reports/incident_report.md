# authwatch Incident Summary Report

## Run Summary

- **Input file:** `data/auth.log`
- **Log format:** `linux`
- **Records inspected:** 78
- **Events normalized:** 76
- **Malformed/unrecognized lines skipped:** 2
- **Total alerts:** 5

## Alerts by Severity

| Severity | Count |
| --- | ---: |
| CRITICAL | 1 |
| HIGH | 3 |
| MEDIUM | 0 |
| LOW | 1 |

## Top Offending Source IPs

| Source IP | Alerts | Total Events | Max Severity |
| --- | ---: | ---: | --- |
| `203.0.113.10` | 1 | 12 | HIGH |
| `203.0.113.42` | 1 | 6 | CRITICAL |
| `203.0.113.25` | 1 | 4 | HIGH |
| `(local)` | 1 | 2 | HIGH |
| `198.51.100.77` | 1 | 1 | LOW |

## Chronological Alert Timeline

| ID | First Seen | Last Seen | Severity | Rule | MITRE | Source IP | Users | Events | Title |
| --- | --- | --- | --- | --- | --- | --- | --- | ---: | --- |
| ALT-0001 | 2026-03-10T02:15:12 | 2026-03-10T02:15:12 | LOW | R005 | T1078 | `198.51.100.77` | ops_lead | 1 | Off-hours login by ops_lead from 198.51.100.77 |
| ALT-0002 | 2026-03-10T10:15:00 | 2026-03-10T10:15:33 | HIGH | R001 | T1110.001 | `203.0.113.10` | admin | 12 | Brute force attempt from 203.0.113.10 |
| ALT-0003 | 2026-03-10T11:30:00 | 2026-03-10T11:33:45 | HIGH | R002 | T1110.003 | `203.0.113.25` | alice, bob, carol, dave | 4 | Password spraying from 203.0.113.25 |
| ALT-0004 | 2026-03-10T13:00:00 | 2026-03-10T13:08:30 | CRITICAL | R003 | T1110 / T1078 | `203.0.113.42` | deploy | 6 | Possible compromise: deploy logged in from 203.0.113.42 after failures |
| ALT-0005 | 2026-03-10T14:30:00 | 2026-03-10T14:30:15 | HIGH | R004 | T1098 / T1136.001 | `(local)` | svc_temp | 2 | Account/privilege change for svc_temp on bastion01 |

## Alert Details & Evidence

### ALT-0001: Off-hours login by ops_lead from 198.51.100.77

- **Rule:** R005 (T1078)
- **Severity:** LOW
- **Window:** 2026-03-10T02:15:12 to 2026-03-10T02:15:12
- **Source IP:** `198.51.100.77`
- **Usernames:** ops_lead
- **Event count:** 1
- **Recommended action:** Confirm with the user whether the off-hours login was expected (e.g. travel or on-call maintenance); review source IP and subsequent session commands.

**Evidence:**

```text
Mar 10 02:15:12 bastion01 sshd[7252]: Accepted password for ops_lead from 198.51.100.77 port 59526 ssh2
```

### ALT-0002: Brute force attempt from 203.0.113.10

- **Rule:** R001 (T1110.001)
- **Severity:** HIGH
- **Window:** 2026-03-10T10:15:00 to 2026-03-10T10:15:33
- **Source IP:** `203.0.113.10`
- **Usernames:** admin
- **Event count:** 12
- **Recommended action:** Block or rate-limit the source IP at the perimeter/firewall, verify whether any targeted accounts logged in successfully, and enforce MFA/lockout policies.

**Evidence:**

```text
Mar 10 10:15:00 bastion01 sshd[3927]: Failed password for invalid user admin from 203.0.113.10 port 56635 ssh2
Mar 10 10:15:03 bastion01 sshd[2743]: Failed password for invalid user admin from 203.0.113.10 port 60489 ssh2
Mar 10 10:15:06 bastion01 sshd[5889]: Failed password for invalid user admin from 203.0.113.10 port 60937 ssh2
Mar 10 10:15:09 bastion01 sshd[9317]: Failed password for invalid user admin from 203.0.113.10 port 59954 ssh2
Mar 10 10:15:12 bastion01 sshd[4258]: Failed password for invalid user admin from 203.0.113.10 port 45008 ssh2
Mar 10 10:15:15 bastion01 sshd[7126]: Failed password for invalid user admin from 203.0.113.10 port 64985 ssh2
Mar 10 10:15:18 bastion01 sshd[3646]: Failed password for invalid user admin from 203.0.113.10 port 57674 ssh2
Mar 10 10:15:21 bastion01 sshd[9689]: Failed password for invalid user admin from 203.0.113.10 port 40018 ssh2
Mar 10 10:15:24 bastion01 sshd[6310]: Failed password for invalid user admin from 203.0.113.10 port 56010 ssh2
Mar 10 10:15:27 bastion01 sshd[1319]: Failed password for invalid user admin from 203.0.113.10 port 43665 ssh2
+2 more
```

### ALT-0003: Password spraying from 203.0.113.25

- **Rule:** R002 (T1110.003)
- **Severity:** HIGH
- **Window:** 2026-03-10T11:30:00 to 2026-03-10T11:33:45
- **Source IP:** `203.0.113.25`
- **Usernames:** alice, bob, carol, dave
- **Event count:** 4
- **Recommended action:** Block the spraying source IP, check targeted accounts for anomalous logins, and notify affected users to rotate weak or shared passwords.

**Evidence:**

```text
Mar 10 11:30:00 bastion01 sshd[9479]: Failed password for alice from 203.0.113.25 port 54794 ssh2
Mar 10 11:31:15 bastion01 sshd[2982]: Failed password for bob from 203.0.113.25 port 48123 ssh2
Mar 10 11:32:30 bastion01 sshd[4681]: Failed password for carol from 203.0.113.25 port 42098 ssh2
Mar 10 11:33:45 bastion01 sshd[6539]: Failed password for dave from 203.0.113.25 port 40689 ssh2
```

### ALT-0004: Possible compromise: deploy logged in from 203.0.113.42 after failures

- **Rule:** R003 (T1110 / T1078)
- **Severity:** CRITICAL
- **Window:** 2026-03-10T13:00:00 to 2026-03-10T13:08:30
- **Source IP:** `203.0.113.42`
- **Usernames:** deploy
- **Event count:** 6
- **Recommended action:** Treat as potential account compromise: terminate active sessions for the user, force an immediate password reset, inspect post-login activity, and block the source IP.

**Evidence:**

```text
Mar 10 13:00:00 bastion01 sshd[5562]: Failed password for deploy from 203.0.113.42 port 61921 ssh2
Mar 10 13:02:05 bastion01 sshd[8953]: Failed password for deploy from 203.0.113.42 port 47020 ssh2
Mar 10 13:04:10 bastion01 sshd[9834]: Failed password for deploy from 203.0.113.42 port 44335 ssh2
Mar 10 13:06:15 bastion01 sshd[8749]: Failed password for deploy from 203.0.113.42 port 53338 ssh2
Mar 10 13:08:20 bastion01 sshd[4119]: Failed password for deploy from 203.0.113.42 port 43090 ssh2
Mar 10 13:08:30 bastion01 sshd[2588]: Accepted password for deploy from 203.0.113.42 port 61593 ssh2
```

### ALT-0005: Account/privilege change for svc_temp on bastion01

- **Rule:** R004 (T1098 / T1136.001)
- **Severity:** HIGH
- **Window:** 2026-03-10T14:30:00 to 2026-03-10T14:30:15
- **Source IP:** `(local)`
- **Usernames:** svc_temp
- **Event count:** 2
- **Recommended action:** Verify with change management or system owners whether the account creation or privileged group modification was authorized; disable unauthorized accounts immediately.

**Evidence:**

```text
Mar 10 14:30:00 bastion01 useradd[5073]: new user: name=svc_temp, UID=1294, GID=1294, home=/home/svc_temp, shell=/bin/bash
Mar 10 14:30:15 bastion01 usermod[9786]: add 'svc_temp' to group 'sudo'
```
