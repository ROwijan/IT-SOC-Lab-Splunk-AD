# 🎬 Scenario 2 — Account Lockout Policy and Detection

**Detection coverage (MITRE ATT&CK):** [T1110.001 — Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
**Data source:** Windows Security event log (Event ID 4740) from the domain controller, forwarded to Splunk
**Status:** Completed (console simulation)

> **Note:** The failed logons were typed manually at the client's console to trigger the policy. This scenario validates the lockout policy and its detection, it is not a simulation of the attack technique. A network-based attempt from Kali is planned.

## 🖇️ Objective

IT side: configure an account lockout policy for the domain. SOC side: detect the resulting lockout in Splunk, identify the locked account and the machine the attempts came from, and raise an alert.

## Part 1 — Configure the policy (IT)

A new domain has no lockout policy by default (`LockoutThreshold = 0`).

![Policy before](scenarios/screenshots/18-lockout-policy-before.png)

I set the domain account lockout policy in the **Default Domain Policy**:

| Setting | Value | Meaning |
|---|---|---|
| Account lockout threshold | 5 | The account locks after 5 failed attempts |
| Account lockout duration | 15 minutes | The account unlocks automatically after 15 minutes |
| Reset account lockout counter after | 15 minutes | The failed-attempt counter resets after 15 minutes without failures |

![Lockout settings](scenarios/screenshots/19-gpo-lockout-settings.png)

After `gpupdate /force`, the new values were confirmed with `Get-ADDefaultDomainPasswordPolicy`.

![Policy after](scenarios/screenshots/20-lockout-policy-after.png)

The policy applies to **every account in the domain**, including `Administrator`. All tests used a single test account to avoid locking out the admin account.

## Part 2 — Trigger the lockout

On WIN11-CL01, I entered the test account with a wrong password 6 times at the sign-in screen. The account was locked.

![Locked account screen](scenarios/screenshots/21-account-locked-screen.png)

On DC01, the account state confirmed the lockout (`LockedOut : True`, `BadLogonCount : 5`).

![User locked out](scenarios/screenshots/22-user-locked-out.png)

## Part 3 — Detect in Splunk

The lockout event (**4740**) is logged on the **domain controller**, not on the client where the attempts were made, so the search targets `host=DC01`.

```
index=main host=DC01 EventCode=4740
```

![Search 4740](scenarios/screenshots/23-search-4740.png)

Fields that matter in the event:

| Field | Value seen | Meaning |
|---|---|---|
| `host` | DC01 | The machine that logged the event |
| `Account_Name` | Two values | The first is the domain controller's machine account, the second is the **account that was locked out** |
| `Caller_Computer_Name` | WIN11-CL01 | The **machine the failed attempts came from** |
| `TaskCategory` | User Account Management | Event category |

![Event details](scenarios/screenshots/24-event-4740-details.png)

A table that answers "who was locked out, and from where":

```
index=main host=DC01 EventCode=4740
| eval locked_account=mvindex(Account_Name,1)
| table _time, locked_account, Caller_Computer_Name, host
```

![Lockout table](scenarios/screenshots/24b-lockout-table.png)

## ❗ Alert

| Setting | Value |
|---|---|
| Title | Account Lockout - lab.local |
| Type | Scheduled, cron `*/5 * * * *` |
| Time range | Last 15 minutes |
| Trigger condition | Number of results is greater than 0 |
| Trigger | Once |
| Throttle | 15 minutes |
| Action | Add to Triggered Alerts, severity High |

![Alert configuration](scenarios/screenshots/25-lockout-alert-config.png)

The alert fired after the lockout.

![Alert triggered](scenarios/screenshots/26-lockout-alert-triggered.png)

## Observations and lessons learned

- **The event is logged on the domain controller.** The `Caller_Computer_Name` field is the first pivot for an analyst: it points to the machine that generated the failed attempts.
- **Counter vs attempts typed.** I typed 6 wrong passwords, but the account showed `BadLogonCount = 5` when locked, which matches the threshold of 5.
- **Check log source health first.** My first lockout test produced no event in Splunk. The cause was not the policy or the audit settings: the Universal Forwarder on DC01 had stopped, and the last event from DC01 was about 3 days old. After restarting the service, the events arrived. I now check `index=main | stats count by host` at the start of every session.
- **Throttling.** The alert window (15 minutes) is longer than the schedule (5 minutes), so without a throttle the same lockout could trigger several times.
- **Lockout can be abused.** An attacker can deliberately lock accounts to disrupt users. This was not tested here.

## Limitations and next steps

- The attempts were typed at the console, not sent over the network.
- The threshold of 5 and the 15-minute values are lab settings.
- Next: run a password-guessing attempt from Kali and compare `Caller_Computer_Name` and the 4625 source fields, then add a password spraying scenario.
