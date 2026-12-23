# SOC Authentication Investigation | Splunk SIEM Lab

## Project Overview

This hands-on SOC lab investigated Windows authentication activity in an isolated Active Directory environment. I generated authorized failed logons, analyzed Windows Security events in Splunk Enterprise, built a threshold-based detection, and correlated failed and successful authentication events.

**Outcome:** A custom Splunk search detected three failed logons for `CORP\karim` on `KBEHNAM` within a fixed five-minute interval. The activity was a controlled test, not a confirmed attack.

## Lab Environment

| Component | Purpose |
|---|---|
| Windows 11 (`KBEHNAM`) | Workstation generating Windows Security events |
| Windows Server 2025 (`DC01`) | Active Directory domain controller for `corp.local` |
| Splunk Enterprise | Search and analyze collected workstation Security logs |
| Windows Event Viewer | Inspect raw authentication events |
| Oracle VirtualBox | Host the lab virtual machines |

**Visibility limitation:** The Splunk investigation confirmed Security logs from `KBEHNAM`; domain controller Security logs were not confirmed in Splunk.

## Investigation Objectives

1. Identify failed Windows logons (Event ID `4625`).
2. Distinguish the failed user from the event's Subject/computer account.
3. Detect repeated failures using SPL.
4. Correlate failures with successful logons (Event ID `4624`).
5. Document the event sequence and assess the result.

## Detection Query

The query extracts the account from the **Account For Which Logon Failed** section of the raw event, normalizes its case, and identifies three or more failures per host and account in a fixed five-minute interval.

```spl
index=* sourcetype="WinEventLog:Security" EventCode=4625
| rex field=_raw "Account For Which Logon Failed:\s+Security ID:[^\r\n]*[\r\n]+\s*Account Name:\s*(?<FailedUser>[^\r\n]+)"
| eval FailedUser=lower(trim(FailedUser))
| where isnotnull(FailedUser)
| bin _time span=5m
| stats count as FailedAttempts by _time host FailedUser
| where FailedAttempts>=3
| sort - _time
```

**Saved Splunk report:** `SOC - Multiple Failed Logins (5 Minutes)`

## Investigation Timeline

The relevant events were recorded on **December 22, 2026** (times as displayed in Splunk).

| Time | Event ID | Logon Type | Account | Observation |
|---|---|---|---|---|
| 13:36:21 | 4625 | 2 | `CORP\karim` | Failed interactive logon |
| 13:36:25 | 4625 | 2 | `CORP\karim` | Failed interactive logon |
| 13:36:28 | 4625 | 2 | `CORP\karim` | Failed interactive logon |
| 13:36:44 | 4624 | 11 | `CORP\karim` | Successful cached interactive logon |
| 13:36:47 | 4624 | 7 | `CORP\karim` | Successful unlock event |

The examined failed event showed substatus `0xC000006A` (incorrect password) and source address `127.0.0.1` (loopback).

## Evidence Screenshots

### Saved detection report
![Saved Splunk detection report](screenshots/splunk_saved_detection_report.png)

### Detection SPL and results
![Splunk failed-login detection](screenshots/splunk_failed_login_detection.png)

### Authentication correlation
![Failed and successful authentication events](screenshots/splunk_authentication_correlation.png)

### Isolated incident timeline
![Five relevant authentication events](screenshots/splunk_isolated_authentication_incident.png)

## Findings and Assessment

- The detection returned a group of **three failed logons** for `karim` on `kbehnam`.
- The isolated timeline contained **three failures and two subsequent successful authentication events**.
- A generic `Account_Name` field was potentially misleading because the raw event also listed the computer account `KBEHNAM$` under **Subject**. Targeted extraction improved accuracy.
- The sequence was consistent with the **authorized lab test**. The available workstation evidence did not establish unauthorized access.

## Limitations and Next Improvements

- Fixed five-minute bins can split closely spaced failures across interval boundaries. Evaluate sliding-window logic.
- The current username normalization does not fully distinguish local and domain identities.
- Add `DC01` Security logs to Splunk for broader domain authentication visibility.
- Tune thresholds, build a Splunk alert, and test against additional authorized scenarios.
- Correlation of 4624 and 4625 provides context, but does not alone prove compromise.

## Skills Demonstrated

- Windows Security Event ID analysis (`4624`, `4625`)
- Splunk Search Processing Language (SPL)
- Raw-event field extraction with `rex`
- Authentication detection and timeline reconstruction
- Evidence-based SOC investigation and documentation

> **Lab ethics:** All authentication attempts described here were performed in an isolated, authorized training environment.
