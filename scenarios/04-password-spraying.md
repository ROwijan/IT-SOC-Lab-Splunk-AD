# 🎬 Scenario 4 — Password Spraying

**Simulated technique (MITRE ATT&CK):** [T1110.003 — Brute Force: Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
**Data source:** Windows Security event log (Event ID 4625) on the target, forwarded to Splunk
**Status:** Completed — real network attack

## 🖇️ Objective

Simulate a password spray: one password tried against many accounts, instead of many passwords against one account (Scenarios 1 and 3). Show that this approach stays under the account lockout policy's radar, and build detection logic that counts **distinct accounts per source**, rather than failures per account.

## Why this is different from brute forcing one account

| | Brute force (Scenario 3) | Password spray (this scenario) |
|---|---|---|
| Attempts per account | Many | One |
| Accounts targeted | One | Many |
| Triggers account lockout? | Yes, after the threshold | No — stays under it |
| Detection logic needed | Count failures per **account** | Count distinct **accounts** tried per **source** |

## Environment

| Item | Value |
|---|---|
| Attacker | KALI01, 192.168.56.40 |
| Target | WIN11-CL01, 192.168.56.30 |
| Target accounts | 7 domain users: 5 new test accounts (`fadwa`, `mohamad`, `zaid`, `bana`, `yazan`) plus the two from earlier scenarios (`ahmad.owijan`, `rama.mohamad`) |
| Spray password | A single, deliberately wrong password not matching any real account |
| Tool | NetExec (`nxc`) |

## Preparation

Created five additional test accounts in the same `LabUsers` OU used in earlier scenarios:

```powershell
$pw = Read-Host -AsSecureString "Password for spray test users"
$names = @("fadwa","mohamad","zaid","bana","yazan")
foreach ($n in $names) {
    New-ADUser -Name $n -SamAccountName $n -UserPrincipalName "$n@lab.local" -Path "OU=LabUsers,DC=lab,DC=local" -AccountPassword $pw -Enabled $true
}
```

On Kali, listed all seven target accounts, one per line:

```bash
cat <<'EOF' > ~/spraylist.txt
fadwa
mohamad
zaid
bana
yazan
ahmad.owijan
rama.mohamad
EOF
```

WIN11-CL01's network profile was already `DomainAuthenticated` this time (it had been `Public` in Scenario 3, before the domain connection was fully established at boot), which already allows inbound file-sharing traffic. The SMB authentication rate limiter was again disabled for the test and restored afterward, as in Scenario 3.

## The attack

```bash
nxc smb 192.168.56.30 -u ~/spraylist.txt -p 'Winter2026!' --timeout 10
```

All seven accounts returned `STATUS_LOGON_FAILURE`. None returned `STATUS_ACCOUNT_LOCKED_OUT`.

![NetExec password spray](screenshots/30-nxc-password-spray.png)

## Detection in Splunk

The detection logic from Scenario 1 counts failures **per account** and would not catch this: each account here only has one failure, well under the threshold of 5. A spray needs the opposite question: *how many different accounts did the same source try?*

```
index=main host=WIN11-CL01 EventCode=4625 earliest=-15m
| eval target=mvindex(Account_Name,1)
| stats dc(target) as distinct_accounts values(target) as targets by Source_Network_Address
| where distinct_accounts >= 3
```

`dc()` (distinct count) counts unique values, not occurrences. One source trying 3 or more different accounts within the search window is flagged.

![Spray detection search](screenshots/31-search-spray-detection.png)

## Confirming the lockout policy did not trigger

```
index=main host=DC01 EventCode=4740 earliest=-15m
```

No results. This is the expected and significant outcome: with only one failed attempt per account, no account came close to the lockout threshold of 5, so the policy from Scenario 2 — effective against the single-account brute force in Scenario 3 — gave no signal here at all.

![No lockout event](screenshots/32-no-lockout-4740.png)

## Observations and lessons learned

1. **Password spraying is designed to evade exactly the control that stopped the earlier attacks.** Account lockout policies count failures per account; a spray never gives any single account enough failures to trip that counter.
2. **The detection has to match the attack's shape, not just the event type.** Both this scenario and Scenario 3 produce 4625 events, but the same per-account counting query that worked in Scenario 1 would stay silent here. Spotting a spray requires pivoting on the source and counting distinct targets.
3. **An empty search result can be meaningful evidence.** The absence of a 4740 event here is not a gap in logging (as it was earlier in Scenario 2, when the forwarder was down) — it is the expected and correct behavior under this specific attack pattern, worth noting rather than ignoring.

## Limitations and next steps

- The spray used a fixed 15-minute window and a `>= 3` threshold; a real spray might be slower (one attempt per account per day, for example) to evade time-windowed detection too.
- Next: detect privileged group membership changes (4728 / 4732), and add Sysmon telemetry for process-level visibility beyond the Security log.
