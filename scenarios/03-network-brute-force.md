# 🎬 Scenario 3 — Network-Based Brute Force (Kali → WIN11-CL01)

**Simulated technique (MITRE ATT&CK):** [T1110.001 — Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
**Data source:** Windows Security event logs (4625 on the client, 4740 on the domain controller), forwarded to Splunk
**Status:** Completed — real network attack (not a console simulation)

## 🖇️ Objective

Run an actual password-guessing attack over the network from the attacker VM (Kali) against a domain account on WIN11-CL01, using SMB authentication, and compare the resulting events to the manual, console-based attempts in Scenarios 1 and 2.

## Environment

| Item | Value |
|---|---|
| Attacker | KALI01, 192.168.56.40 |
| Target | WIN11-CL01, 192.168.56.30 (domain-joined) |
| Target account | `ahmad.owijan` |
| Tool | NetExec (`nxc`), the maintained successor to CrackMapExec on current Kali |

## Preparation

1. **Network profile.** WIN11-CL01's host-only adapter had to be set to the `Private` category (Windows blocks most inbound connections on `Public` by default):
   ```powershell
   Set-NetConnectionProfile -InterfaceAlias "Ethernet" -NetworkCategory Private
   ```
2. **Firewall.** Enabled the File and Printer Sharing rule group so SMB (port 445) accepts inbound connections:
   ```powershell
   Enable-NetFirewallRule -DisplayGroup "File and Printer Sharing"
   ```
3. **Wordlist.** A short list of deliberately wrong passwords on Kali (the goal is detection, not actually guessing the password):
   ```bash
   cat <<'EOF' > ~/wrongpasswords.txt
   Passw0rd1
   Passw0rd2
   Passw0rd3
   Passw0rd4
   Passw0rd5
   Passw0rd6
   EOF
   ```

## Obstacle: SMB authentication rate limiter

The first attempts all failed with `NETBIOS connection timed out`, not a password error. WIN11-CL01 reports as **Windows 11 24H2 / Server 2025 (build 26100)**, which ships a security feature introduced in this release: the SMB server now **requires signing by default** and adds a **2-second delay after every failed NTLM authentication attempt**, specifically to slow down brute-force tools like this one. The attack tool's connection timeout was shorter than the accumulated delay, so every attempt appeared to fail before the server could respond.

For this lab test, the delay was temporarily disabled to let the attack run at a normal pace:
```powershell
Set-SmbServerConfiguration -InvalidAuthenticationDelayTimeInMs 0 -Force
```
and restored afterward:
```powershell
Set-SmbServerConfiguration -InvalidAuthenticationDelayTimeInMs 2000 -Force
```

This was not a bug to route around quietly — it is a real, current Windows defense against exactly this kind of attack, and is noted as a finding below.

## 🛑 The attack

```bash
nxc smb 192.168.56.30 -u ahmad.owijan -p ~/wrongpasswords.txt
```

Result: five `STATUS_LOGON_FAILURE` responses, then `STATUS_ACCOUNT_LOCKED_OUT` on the sixth attempt — the domain's lockout policy (threshold 5, from Scenario 2) triggered from a real network attack, not just from typing at a console.

![NetExec SMB attack](screenshots/27-nxc-smb-attack.png)

## 🔎 Detection in Splunk

**Failed logons on the target (4625):**

```
index=main host=WIN11-CL01 EventCode=4625 | table _time, Logon_Type, Source_Network_Address
```

| Field | Console attempt (Scenario 1) | Network attempt (this scenario) |
|---|---|---|
| `Logon_Type` | 2 (interactive) | **3** (network) |
| `Source_Network_Address` | 127.0.0.1 | **192.168.56.40** (the attacker's real IP) |

![Search 4625 from the network](screenshots/28-search-4625-network.png)

**Lockout event on the domain controller (4740):**

```
index=main host=DC01 EventCode=4740
```

![Event 4740 from the network attack](screenshots/29-event-4740-network.png)

## Key finding: `Caller_Computer_Name` was empty

In Scenario 2 (manual lockout at the console), the 4740 event's `Caller_Computer_Name` field showed `WIN11-CL01`. In this network-based test, the **same field was empty**. The cause was not investigated further — it is left as an open question — but the practical takeaway holds either way: an analyst should not rely on a single field as the only source for "where did this come from." The attacker's IP address was fully visible in the **4625 event on the target machine** (`Source_Network_Address`), which turned out to be the more reliable source for attribution in this case.

## Observations and lessons learned

1. **Windows 11 24H2 / Server 2025 actively resists this kind of test.** The built-in SMB authentication rate limiter (2-second delay per failed attempt, on by default) is a genuine, current brute-force mitigation — not a lab artifact. In a real assessment, this would need to be accounted for rather than worked around.
2. **Event counts did not map 1:1 to passwords sent.** Six passwords were sent, but the 4625 search returned ten events, in two tight clusters. Counting raw event rows is not the same as counting attack attempts.
3. **A single field is not enough for attribution.** `Caller_Computer_Name` on the domain controller's 4740 event was empty here; the attacker's address was found on the 4625 event on the target instead.
4. **The same domain lockout policy defended the account regardless of attack method** (console or network), confirming the detection built in Scenario 2 generalizes.

## Next steps

- Investigate why `Caller_Computer_Name` was empty for a network-sourced lockout.
- Build a password-spraying scenario (T1110.003): one password against several accounts, which needs different detection logic than this one (count by target account, not by source).
- Add detections for privileged group changes (4728 / 4732).
