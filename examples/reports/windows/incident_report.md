# authwatch Incident Summary Report

## Run Summary

- **Input file:** `data/windows_security.csv`
- **Log format:** `windows`
- **Records inspected:** 80
- **Events normalized:** 79
- **Malformed/unrecognized lines skipped:** 1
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
| ALT-0005 | 2026-03-10T14:30:00 | 2026-03-10T14:30:15 | HIGH | R004 | T1098 / T1136.001 | `(local)` | svc_temp | 2 | Account/privilege change for svc_temp on DC01 |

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
2026-03-10T02:15:12Z,4624,CORP\ops_lead,198.51.100.77,10,DC01,,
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
2026-03-10T10:15:00Z,4625,CORP\admin,203.0.113.10,3,DC01,,
2026-03-10T10:15:03Z,4625,CORP\admin,203.0.113.10,3,DC01,,
2026-03-10T10:15:06Z,4625,CORP\admin,203.0.113.10,3,DC01,,
2026-03-10T10:15:09Z,4625,CORP\admin,203.0.113.10,3,DC01,,
2026-03-10T10:15:12Z,4625,CORP\admin,203.0.113.10,3,DC01,,
2026-03-10T10:15:15Z,4625,CORP\admin,203.0.113.10,3,DC01,,
2026-03-10T10:15:18Z,4625,CORP\admin,203.0.113.10,3,DC01,,
2026-03-10T10:15:21Z,4625,CORP\admin,203.0.113.10,3,DC01,,
2026-03-10T10:15:24Z,4625,CORP\admin,203.0.113.10,3,DC01,,
2026-03-10T10:15:27Z,4625,CORP\admin,203.0.113.10,3,DC01,,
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
2026-03-10T11:30:00Z,4625,CORP\alice,203.0.113.25,3,DC01,,
2026-03-10T11:31:15Z,4625,CORP\bob,203.0.113.25,3,DC01,,
2026-03-10T11:32:30Z,4625,CORP\carol,203.0.113.25,3,DC01,,
2026-03-10T11:33:45Z,4625,CORP\dave,203.0.113.25,3,DC01,,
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
2026-03-10T13:00:00Z,4625,CORP\deploy,203.0.113.42,10,DC01,,
2026-03-10T13:02:05Z,4625,CORP\deploy,203.0.113.42,10,DC01,,
2026-03-10T13:04:10Z,4625,CORP\deploy,203.0.113.42,10,DC01,,
2026-03-10T13:06:15Z,4625,CORP\deploy,203.0.113.42,10,DC01,,
2026-03-10T13:08:20Z,4625,CORP\deploy,203.0.113.42,10,DC01,,
2026-03-10T13:08:30Z,4624,CORP\deploy,203.0.113.42,10,DC01,,
```

### ALT-0005: Account/privilege change for svc_temp on DC01

- **Rule:** R004 (T1098 / T1136.001)
- **Severity:** HIGH
- **Window:** 2026-03-10T14:30:00 to 2026-03-10T14:30:15
- **Source IP:** `(local)`
- **Usernames:** svc_temp
- **Event count:** 2
- **Recommended action:** Verify with change management or system owners whether the account creation or privileged group modification was authorized; disable unauthorized accounts immediately.

**Evidence:**

```text
2026-03-10T14:30:00Z,4720,CORP\svc_temp,-,2,DC01,,
2026-03-10T14:30:15Z,4732,Administrators,-,2,DC01,Administrators,"CN=svc_temp,CN=Users,DC=corp,DC=example"
```
