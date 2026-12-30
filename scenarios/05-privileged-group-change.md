# 🎬 Scenario 5 — Privileged Group Membership Change

**Simulated technique (MITRE ATT&CK):** [T1098 — Account Manipulation](https://attack.mitre.org/techniques/T1098/)
**Data source:** Windows Security event log (Event IDs 4728, 4729) on the domain controller, forwarded to Splunk
**Status:** Completed

## 🖇️ Objective

Simulate a privilege escalation step: adding an account to a highly sensitive group (Domain Admins), and build a detection that fires immediately on a single occurrence — unlike the earlier scenarios, which detect a pattern of repeated events.

## Why this scenario is different

Scenarios 1, 3, and 4 all detect **repeated** failures (5+ failed logons, or several accounts tried by one source). A privileged group change is different: **one** occurrence is already significant. The detection logic here does not count or threshold anything — any match is worth a Critical alert.

## Environment

| Item | Value |
|---|---|
| Domain controller | DC01 |
| Target group | `Domain Admins` |
| Test account | `zaid` (one of the Scenario 4 spray-test accounts) |

## Steps

**Add the account to Domain Admins:**
```powershell
Add-ADGroupMember -Identity "Domain Admins" -Members zaid
Get-ADGroupMember -Identity "Domain Admins" | Select-Object Name, SamAccountName
```

**Remove it again, to capture the matching removal event:**
```powershell
Remove-ADGroupMember -Identity "Domain Admins" -Members zaid -Confirm:$false
```

## 🔎 Investigation in Splunk

**Addition (Event 4728):**
```
index=main host=DC01 EventCode=4728
```

Opening the full event message showed its structure:

| Field | Value seen | Meaning |
|---|---|---|
| `Account_Name` | Two values: `Administrator`, then `CN=zaid,OU=LabUsers,DC=lab,DC=local` | The first is **who made the change** (Subject); the second is the **account that was added**, given as a full distinguished name, not a short username |
| `Group_Name` | Domain Admins | The group that was changed |
| `TaskCategory` | Security Group Management | Event category |

**Removal (Event 4729)** showed the exact same structure, confirming both events can be parsed the same way:
```
index=main host=DC01 EventCode=4729
```

## Detection logic

The member field is a distinguished name (`CN=zaid,OU=...`), not a plain username, so it needs extracting with `rex`:

```
index=main host=DC01 EventCode=4728
| eval performed_by=mvindex(Account_Name,0)
| eval member_dn=mvindex(Account_Name,1)
| rex field=member_dn "CN=(?<member>[^,]+)"
| search Group_Name="Domain Admins" OR Group_Name="Enterprise Admins" OR Group_Name="Schema Admins"
| table _time, performed_by, member, Group_Name
```

![Detection search result](screenshots/34b-privileged-group-search-result.png)

- `mvindex(Account_Name,0)` and `mvindex(Account_Name,1)` separate the two values of the multivalue field, as in earlier scenarios.
- `rex ... "CN=(?<member>[^,]+)"` pulls just the account name out of the distinguished name.
- The `search` line restricts the alert to the three most sensitive built-in groups; a change to an ordinary group would not match.

A combined version covering both the addition and the removal was used during investigation:
```
index=main host=DC01 (EventCode=4728 OR EventCode=4729)
| eval action=if(EventCode=4728, "Added", "Removed")
| eval performed_by=mvindex(Account_Name,0)
| eval member_dn=mvindex(Account_Name,1)
| rex field=member_dn "CN=(?<member>[^,]+)"
| search Group_Name="Domain Admins" OR Group_Name="Enterprise Admins" OR Group_Name="Schema Admins"
| table _time, action, performed_by, member, Group_Name
```
The alert itself only watches the addition (4728), since that is the escalation event.

## ❗Alert

| Setting | Value |
|---|---|
| Title | Privileged Group Membership Change - lab.local |
| Type | Scheduled, cron `*/5 * * * *` |
| Time range | Last 15 minutes |
| Trigger condition | Number of results is greater than 0 |
| Trigger | Once |
| Throttle | Not used — the event is rare enough that repeated firing is not a practical concern |
| Action | Add to Triggered Alerts, severity Critical |

![Alert configuration](screenshots/33-privileged-group-alert-config.png)

The alert fired after adding `zaid` to Domain Admins.

![Alert triggered](screenshots/34-privileged-group-alert-triggered.png)

## Observations and lessons learned

1. **The member field is a distinguished name, not a username.** Unlike the logon events in earlier scenarios, the added/removed account appears as `CN=name,OU=...,DC=...`, so the detection needs a regex extraction, not a simple field lookup.
2. **Severity should match impact, not frequency.** Earlier alerts relied on thresholds (5 failures, 3+ accounts) because a single failed logon is normal. Here, a single event is the whole story — no threshold is appropriate.
3. **The gap between performing an action and searching for it in Splunk is easy to underestimate.** Several tests during this project returned "no results" only because the event had already aged out of the default 15-minute search window by the time the search ran. Testing with a wider window first, then confirming the final 15-minute alert separately, avoids chasing a false problem.

## Limitations and next steps

- Only `Domain Admins`, `Enterprise Admins`, and `Schema Admins` are covered; other sensitive groups (e.g., a custom "IT Admins" group) would need to be added explicitly.
- Next: Sysmon telemetry for process-level visibility, and the remaining IT tasks (password policy, shared folder permissions, user lifecycle, DC backup).
