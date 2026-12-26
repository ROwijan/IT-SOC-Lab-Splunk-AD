# 🎬 Scenario 1 — Failed vs Successful Domain Logons

**Detection coverage (MITRE ATT&CK):** [T1110.001 — Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/)

**Note:** The failed logons were typed manually at the client's console to generate the events. This scenario validates the detection logic, it is not a simulation of the attack technique. A network-based brute force from Kali is planned.

## 🖇️ Objective

Generate failed and successful domain logons on a domain-joined client, find the events in Splunk, understand their fields, and build an alert that detects repeated failed logons against the same account.

## Environment

| Item | Value |
|---|---|
| Target machine | WIN11-CL01 (domain-joined Windows 11) |
| Domain | `lab.local` |
| Accounts | Two test domain users in the `LabUsers` OU |
| SIEM | Splunk Enterprise on SPLUNK01 |

## ✒️ Steps

1. **Created the test accounts.** Added an Organizational Unit `LabUsers` and two domain users on DC01 (PowerShell, `New-ADUser`).
2. **Successful logon.** Signed in to WIN11-CL01 with the first account, then signed out.
3. **Failed logons.** On the sign-in screen, used **Other user** and entered the second account with a wrong password **6 times**. Windows began delaying further attempts.
4. **Successful logon after failures.** Signed in with the second account using the correct password.

> **Note:** The failed logons were generated at the console of the client, not from the attacker VM. A network-based attempt from Kali is planned for a later scenario.

![Failed logon attempt](screenshots/12-failed-logon-attempt.png)

## 🔎 Investigation in Splunk

**Failed logons (Event ID 4625):**

```
index=main host=WIN11-CL01 EventCode=4625
```

The search returned **6 events**, matching the 6 attempts. Opening one event shows the fields that matter:

| Field | Value seen | Meaning |
|---|---|---|
| `Failure_Reason` | Unknown user name or bad password | The logon failed |
| `Logon_Type` | 2 | Interactive logon (keyboard at the machine). A network logon would be type 3 |
| `Source_Network_Address` | 127.0.0.1 | The attempt came from the machine itself. A remote attack would show the attacker's IP |
| `Sub_Status` | 0xC000006A | The user name is valid, the password is wrong. (`0xC0000064` would mean the user does not exist) |
| `Account_Name` | Two values | The machine account that processed the logon, and the target account |

![Search 4625](screenshots/13-search-4625.png)
![Event details](screenshots/14-event-4625-details.png)

**Successful logons (Event ID 4624):**

```
index=main host=WIN11-CL01 EventCode=4624 Logon_Type=2 NOT Account_Name="DWM-*" NOT Account_Name="UMFD-*"
| eval user=mvindex(Account_Name,1)
| table _time, user, Logon_Type, Source_Network_Address
```

The `DWM-*` and `UMFD-*` accounts are virtual accounts Windows creates for every interactive session (Desktop Window Manager and User-Mode Font Driver). They are normal noise and are filtered out.

![Search 4624](screenshots/15-search-4624.png)

## Detection logic

```
index=main host=WIN11-CL01 EventCode=4625
| eval target=mvindex(Account_Name,1)
| stats count by target
| where count >= 5
```

1. Take the failed logon events.
2. Extract the **target account** (the second value of `Account_Name`).
3. Count failures per account.
4. Keep only accounts with **5 or more** failures.

The search returns a row only when the condition is met, which is what triggers the alert.

## ❗Alert configuration

| Setting | Value |
|---|---|
| Title | Multiple Failed Logons - WIN11-CL01 |
| Type | Scheduled, cron `*/5 * * * *` (every 5 minutes) |
| Time range | Last 60 minutes (initial test) |
| Trigger condition | Number of results is greater than 0 |
| Trigger | Once |
| Action | Add to Triggered Alerts, severity Medium |

![Alert configuration](screenshots/16-alert-config.png)

## Result

The alert fired at its first scheduled run. The result shows the target account with a count of 6.

![Alert triggered](screenshots/17-alert-triggered.png)
![Alert results](screenshots/17b-alert-results.png)

## Observations and limitations

- A 60-minute window means the same events can trigger the alert on every run until they age out. Planned tuning: a **15-minute window** and **throttling**.
- The threshold of 5 is a lab value. In a real environment it would be tuned to the normal rate of user typing mistakes.
- Searches for Kerberos/NTLM failures (4771, 4776) on DC01 returned no results. The domain controller's audit policy for these categories still needs to be checked.
- This scenario only covers repeated attempts against **one account**. Password spraying (one password against many accounts) needs different logic and is planned as a separate scenario.

## Next steps

- Tune the alert (window and throttling).
- Run a network-based attempt from Kali and compare `Logon_Type` and `Source_Network_Address`.
- Add detections for account lockout (4740) and privileged group changes (4728 / 4732).
