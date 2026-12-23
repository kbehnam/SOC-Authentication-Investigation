# SOC Incident Investigation Report

## 1. Incident Overview

**Incident ID:** SOC-LAB-004

**Investigation Date:** December 22, 2026

**Incident Type:** Repeated Failed Authentication Attempts

**Affected Account:** CORP\karim

**Affected Host:** KBEHNAM

**Environment:** Isolated Active Directory Home Lab

**Tools Used:** Windows Event Viewer, Splunk Enterprise

**Classification:** Authorized Security Simulation

**Final Severity:** Informational

## 2. Executive Summary

During an authorized cybersecurity home-lab exercise, multiple

failed authentication attempts were generated against the domain

account CORP\karim on a Windows 11 workstation.

Windows Security logs recorded three failed interactive logon

attempts within approximately seven seconds, followed by

successful authentication events.

The activity was investigated using Windows Event Viewer and

Splunk Enterprise.

Windows Event ID 4625 confirmed the failed authentication

attempts, while Event ID 4624 confirmed subsequent successful

authentication activity.

A custom Splunk SPL detection identified three failed logon

attempts within a five-minute window.

Further investigation established that the activity originated

from an authorized, controlled simulation.

No evidence of unauthorized access was identified within the

scope of the investigation.

The incident was classified as informational, and no containment

actions were required.

## 3. Evidence Collection

### 3.1 Windows Security Event Logs

Windows Event Viewer was used to examine authentication

activity recorded on the Windows 11 workstation.

The following Windows Security Event IDs were investigated:

| Event ID | Description | Investigation Relevance |

|----------|-------------|-------------------------|

| 4625 | Failed logon | Identified unsuccessful authentication attempts |

| 4624 | Successful logon | Confirmed successful authentication following failures |

The failed authentication events contained the following details:

- **Target Account:** CORP\karim

- **Workstation:** KBEHNAM

- **Logon Type:** 2 (Interactive)

- **Failure Status:** 0xC000006D

- **Failure Substatus:** 0xC000006A

- **Source IP Address:** 127.0.0.1

- **Authentication Package:** Negotiate

- **Logon Process:** User32

The failure substatus 0xC000006A indicated that an incorrect

password was supplied.

The source address 127.0.0.1 indicated a local authentication

attempt originating from the workstation itself.

### 3.2 Splunk SIEM Investigation

Splunk Enterprise was used to search, analyze, and correlate

Windows Security events collected from the workstation.

The investigation included:

1\. Searching for Windows Event ID 4625.

2\. Extracting the account associated with failed authentication.

3\. Normalizing account names to lowercase.

4\. Counting failed authentication attempts.

5\. Identifying three or more failures within a five-minute window.

6\. Correlating failed logons with successful authentication events.

7\. Isolating the relevant events using timestamps.

A custom SPL detection successfully identified three failed

authentication attempts for the account "karim" within a

five-minute window.

## 4. Authentication Timeline

The following events were recorded on December 22, 2026.

| Time | Event ID | Logon Type | Account | Result |

|------|----------|------------|---------|--------|

| 13:36:21 | 4625 | 2 | CORP\karim | Failed |

| 13:36:25 | 4625 | 2 | CORP\karim | Failed |

| 13:36:28 | 4625 | 2 | CORP\karim | Failed |

| 13:36:44 | 4624 | 11 | CORP\karim | Successful |

| 13:36:47 | 4624 | 7 | CORP\karim | Successful |

### Timeline Analysis

Three failed interactive authentication attempts occurred

within approximately seven seconds.

A successful cached interactive logon (Type 11) was recorded

approximately 16 seconds after the final failed attempt.

A successful workstation unlock (Type 7) followed shortly

afterward.

All five events were associated with the same domain account

and workstation.

The observed sequence was consistent with the controlled

authentication test performed during the lab exercise.

## 5. Detection Logic and SPL Queries

### 5.1 Failed Authentication Search

```spl
index=* sourcetype="WinEventLog:Security" EventCode=4625
| table _time host EventCode Account_Name Logon_Type
| sort - _time
```

### 5.2 Correct Account Extraction

```spl
index=* sourcetype="WinEventLog:Security" EventCode=4625
| rex field=_raw "Account For Which Logon Failed:\s+Security ID:[^\r\n]*[\r\n]+\s*Account Name:\s*(?<FailedUser>[^\r\n]+)"
| table _time host FailedUser
| sort - _time
```

The extraction selects the failed account rather than the Subject computer account `KBEHNAM$`.

### 5.3 Multiple Failed Logins Detection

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

**Result:** Three failed logons for `karim` on `kbehnam` in one fixed five-minute interval. Saved report: `SOC - Multiple Failed Logins (5 Minutes)`.

### 5.4 Authentication Correlation

```spl
index=* sourcetype="WinEventLog:Security" (EventCode=4624 OR EventCode=4625)
| rex field=_raw "Account For Which Logon Failed:\s+Security ID:[^\r\n]*[\r\n]+\s*Account Name:\s*(?<FailedUser>[^\r\n]+)"
| rex field=_raw "New Logon:\s+Security ID:[^\r\n]*[\r\n]+\s*Account Name:\s*(?<SuccessfulUser>[^\r\n]+)"
| eval User=lower(trim(coalesce(FailedUser,SuccessfulUser)))
| where User="karim"
| table _time host EventCode User Logon_Type
| sort _time
```

### 5.5 Detection Limitations

- Fixed five-minute windows can split nearby failures.
- Only workstation Security logs were confirmed in Splunk.
- Username normalization does not fully distinguish local and domain accounts.
- The threshold was selected for lab testing, not production.
- Repeated failures alone do not establish malicious activity.

## 6. Findings and Security Assessment

### 6.1 Key Findings

The investigation identified the following findings:

1. Three failed authentication attempts were recorded against
   the domain account CORP\karim within approximately seven
   seconds.

2. All three failures were recorded on the Windows 11
   workstation KBEHNAM.

3. Windows Security Event ID 4625 confirmed the failed
   authentication attempts.

4. The failure substatus 0xC000006A indicated that incorrect
   passwords were supplied.

5. Two successful authentication events (Event ID 4624)
   followed the failed attempts.

6. The successful events included Logon Type 11 (Cached
   Interactive) and Logon Type 7 (Unlock).

7. Splunk Enterprise successfully detected three failed
   authentication attempts within a five-minute interval.

8. The activity was generated during an authorized
   cybersecurity lab exercise.

### 6.2 Security Assessment

Repeated authentication failures followed by successful
authentication can warrant investigation because similar
patterns may occur during password-guessing attacks.

However, the presence of this pattern alone does not
confirm malicious activity.

In this investigation, the authentication attempts were
intentionally generated as part of an authorized security
simulation.

The observed events were consistent with the expected
behavior of the controlled test.

No evidence of unauthorized access was identified within
the scope of the collected workstation logs.

### 6.3 Incident Classification

**Initial Detection:** Multiple Failed Authentication Attempts

**Final Classification:** Authorized Security Simulation

**Final Severity:** Informational

**Confirmed Security Compromise:** No evidence identified

**Containment Required:** No

**Investigation Status:** Closed

### 6.4 Analyst Conclusion

The investigation successfully identified and correlated
Windows authentication failures and subsequent successful
authentication events.

The custom Splunk detection correctly identified repeated
failed authentication attempts within the configured
five-minute interval.

After reviewing the authentication timeline and confirming
the authorized nature of the activity, the investigation
was classified as informational.

No additional incident-response actions were required
for the controlled lab activity.

## 7. Security Recommendations and Detection Improvements

### 7.1 Authentication Security

Although the investigated activity was part of an authorized
security simulation, several security improvements could
help reduce authentication-related risks.

Recommended improvements include:

1. Configure an appropriate Active Directory account lockout
   policy to limit repeated password-guessing attempts.

2. Enforce strong password requirements and encourage the
   use of unique passwords.

3. Implement multifactor authentication (MFA) for supported
   authentication workflows, particularly privileged and
   remote access.

4. Apply the principle of least privilege to domain accounts
   and administrative access.

5. Regularly review authentication failures to identify
   unusual patterns or repeated account targeting.

### 7.2 Security Monitoring Improvements

The investigation successfully collected Windows Security
events from the Windows 11 workstation.

However, monitoring coverage could be improved by:

1. Forwarding Windows Security logs from the Active Directory
   domain controller (DC01) to Splunk.

2. Monitoring Event ID 4625 for failed authentication attempts.

3. Monitoring Event ID 4624 for successful authentication.

4. Monitoring Event ID 4740 for account lockout events.

5. Monitoring Event ID 4771 for Kerberos pre-authentication
   failures and Event ID 4776 for NTLM credential validation.

6. Correlating authentication events across multiple systems
   to identify broader suspicious activity.

These improvements would provide greater visibility into
authentication activity across the Active Directory environment.

### 7.3 Splunk Detection Improvements

The existing detection successfully identified three failed
authentication attempts within a five-minute interval.

Future improvements could include:

1. Replacing fixed five-minute intervals with sliding-window
   detection logic to reduce missed activity near time boundaries.

2. Including account domain information when normalizing
   usernames to distinguish local and domain accounts.

3. Creating a Splunk alert that triggers when the detection
   threshold is exceeded.

4. Developing a dashboard to visualize authentication failures
   by account, host, and time.

5. Correlating repeated failed authentication attempts with
   subsequent successful authentication events.

6. Tuning detection thresholds to reduce false positives
   while maintaining useful detection coverage.

### 7.4 Recommended Follow-Up Actions

The following improvements are proposed for future lab work:

- Configure centralized domain controller log collection.
- Test authentication monitoring across multiple endpoints.
- Develop and validate additional authentication detections.
- Create a Splunk authentication monitoring dashboard.
- Document detection results and limitations.

These actions are recommendations for future improvements
and were not required to resolve the controlled lab incident.

## 8. Conclusion and Skills Demonstrated

### 8.1 Final Investigation Conclusion

This investigation successfully demonstrated the detection,
analysis, and correlation of Windows authentication events
within an isolated Active Directory home lab.

Three failed interactive authentication attempts were
recorded against the domain account CORP\karim on the
Windows 11 workstation KBEHNAM.

The failed authentication attempts were followed by two
successful authentication events.

Windows Event Viewer and Splunk Enterprise were used to
investigate the activity and reconstruct the authentication
timeline.

A custom Splunk SPL detection successfully identified
three failed authentication attempts within a fixed
five-minute interval.

Further investigation confirmed that the activity was
generated during an authorized security simulation.

No evidence of unauthorized access was identified within
the scope of the collected workstation logs.

The investigation was classified as informational,
and no containment actions were required.

### 8.2 Technical Skills Demonstrated

The following technical skills were practiced during
this investigation:

**Windows Security Monitoring**
- Analyzing Windows Security Event IDs 4624 and 4625.
- Interpreting authentication logon types.
- Investigating authentication failure status codes.
- Identifying relevant account and workstation information.

**Splunk SIEM Operations**
- Searching Windows Security logs using SPL.
- Extracting fields using regular expressions.
- Normalizing usernames for consistent analysis.
- Aggregating authentication failures.
- Creating threshold-based detection queries.
- Saving reusable Splunk reports.

**Security Investigation**
- Investigating repeated authentication failures.
- Correlating failed and successful authentication events.
- Reconstructing an authentication timeline.
- Distinguishing suspicious patterns from confirmed attacks.
- Identifying monitoring and detection limitations.

**Security Documentation**
- Writing a structured incident investigation report.
- Documenting evidence and technical findings.
- Explaining detection logic and limitations.
- Providing security recommendations.

### 8.3 Lessons Learned

This project reinforced several important security
operations concepts:

1. Windows authentication logs provide valuable
   information for investigating suspicious activity.

2. Event field interpretation is essential because
   authentication events can contain multiple account names.

3. Username normalization improves consistency when
   analyzing authentication activity.

4. Detection thresholds help identify patterns but
   do not independently establish malicious intent.

5. Correlating multiple event types provides additional
   context for security investigations.

6. Accurate timestamps are essential for reconstructing
   incident timelines.

7. Centralized logging improves visibility across
   an Active Directory environment.

8. Clear documentation is an important part of
   professional security operations.

### 8.4 Final Project Outcome

**Project:** SOC Authentication Investigation

**Environment:** Windows 11, Windows Server 2025,
Active Directory, Splunk Enterprise

**Detection Developed:** Multiple Failed Logins
Within Five Minutes

**Detection Result:** Successfully Triggered

**Investigation Result:** Authorized Security Simulation

**Final Severity:** Informational

**Project Status:** Completed

This project demonstrates foundational SOC analyst
skills in Windows security monitoring, SIEM analysis,
authentication investigation, detection development,
and incident documentation.