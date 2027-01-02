# 🖥️ IT-SOC-Lab-Splunk-AD — IT + SOC Home Lab (Splunk & Active Directory) 

A hands-on home lab that combines **IT administration** (Windows Server, Active Directory, DNS) with **SOC monitoring** (Splunk Enterprise, Universal Forwarders, detection alerts). Everything runs in VirtualBox on an isolated host-only network.

> This lab complements my earlier Wazuh-based project: [SOC-Lab](https://github.com/ROwijan/SOC-Lab). That one focuses on network scanning and SSH brute force. This one focuses on a **Windows domain environment** and **Splunk detections**.

---

## 📍 Overview

- Build a small enterprise-style network with a domain controller, a domain-joined Windows 11 client, a Splunk SIEM and a Kali attacker.
- Forward Windows event logs to Splunk and investigate authentication events.
- Write detection alerts in SPL (Splunk Search Processing Language) and test them.
- Document the build, the problems I hit, and how I solved them.

## Lab architecture

| VM | OS | Role | Host-only IP |
|---|---|---|---|
| DC01 | Windows Server 2022 | Domain controller (`lab.local`), DNS | 192.168.56.10 |
| SPLUNK01 | Ubuntu Server | Splunk Enterprise (SIEM) | 192.168.56.20 |
| WIN11-CL01 | Windows 11 | Domain-joined client (victim) | 192.168.56.30 |
| KALI01 | Kali Linux | Attacker | 192.168.56.40 |

**Network design**

- Every VM has two adapters: **Adapter 1 = NAT** (internet access) and **Adapter 2 = Host-only** (lab traffic).
- Host-only network: `192.168.56.0/24` (host adapter `192.168.56.1`). **DHCP is disabled**; all lab addresses are static.
- No default gateway is set on the host-only adapters. The NAT adapter provides the route to the internet.
- Domain: `lab.local` (NetBIOS `LAB`). DC01 is the DNS server for the domain and forwards external names to `8.8.8.8`.

![Host-only network](scenarios/screenshots/01-host-only-network.png)

## IT Administration

The lab is not only a monitoring exercise: the environment itself had to be built and administered first. These are the IT tasks completed so far.

| Area | Task | How |
|---|---|---|
| Networking | Planned the address space and set static IPs on four VMs | Netplan (Linux), PowerShell `New-NetIPAddress` (Windows), `nmcli` (Kali) |
| Active Directory | Installed AD DS and promoted DC01 to a domain controller for a new forest `lab.local` | `Install-WindowsFeature`, `Install-ADDSForest` |
| DNS | Pointed clients to DC01, set a forwarder for external names, cleaned stale records, restricted DNS to the host-only address | DNS Server cmdlets, `dnscmd` |
| Identity | Created an Organizational Unit and test domain users | `New-ADOrganizationalUnit`, `New-ADUser` |
| Endpoint management | Joined Windows 11 to the domain | `Add-Computer` |
| Group Policy | Configured the domain account lockout policy (threshold 5, duration 15 min, reset 15 min) | Group Policy Management, Default Domain Policy |
| Password policy | [Configured and tested the domain password policy](scenarios/06-it-tasks.md#password-policy) (min length 10, history 5, max age 90 days) | Group Policy Management, Default Domain Policy |
| User lifecycle | [Created, reset, disabled, and removed a test account](scenarios/06-it-tasks.md#user-lifecycle), including a real password-policy obstacle during onboarding | Active Directory cmdlets (`New-ADUser`, `Disable-ADAccount`, `Remove-ADUser`) |
| Shared folder permissions | [Created a role-based shared folder](scenarios/06-it-tasks.md#shared-folder-with-role-based-permissions) with NTFS + share permissions across two security groups, tested with both a successful write and a denied write | Active Directory groups, `icacls`, `New-SmbShare` |
| Linux services | Installed Splunk as a service running under a dedicated non-root user, with boot-start configured | `systemd`, least privilege |
| Backup & restore | [Backed up DC01's system state and recovered a deleted AD object via AD Recycle Bin](scenarios/06-it-tasks.md#domain-controller-backup-and-restore) | Windows Server Backup, `wbadmin`, AD Recycle Bin |

## Tools

| Tool | Purpose |
|---|---|
| VirtualBox | Virtualization |
| Splunk Enterprise 10.6.2.5 | SIEM: search, dashboards, alerts |
| Splunk Universal Forwarder 10.9.0.3 | Ships Windows event logs to Splunk |
| Active Directory Domain Services + DNS | Domain environment |
| Kali Linux | Attack simulation (planned) |

## ✅ Progress

- [x] Network design and static addressing for all four VMs
- [x] Connectivity verified between VMs (ping from Kali)
- [x] Splunk Enterprise installed, running as a non-root user (boot-start configured)
- [x] DC01 promoted to domain controller (`lab.local`) and DNS cleaned up
- [x] WIN11-CL01 joined to the domain
- [x] Universal Forwarders on DC01 and WIN11-CL01 sending Application, Security and System logs
- [x] Scenario 1: failed vs successful domain logons (4625 / 4624) with a working Splunk alert
- [x] Account lockout policy configured through Group Policy
- [x] Scenario 2: account lockout detection (4740) with a working Splunk alert
- [ ] Sysmon telemetry on the Windows hosts
- [x] Attacks launched from Kali against the domain (Scenario 3)
- [x] Password spraying detection (Scenario 4)
- [x] Privileged group change detection (4728 / 4732)
- [x] Domain password policy configured and tested (min length 10, history 5, max age 90 days)
- [x] User lifecycle tested (onboarding, reset, disable, removal)
- [x] Shared folder with role-based permissions (NTFS + share) tested
- [x] DC system-state backup and AD Recycle Bin restore tested
- [ ] Alert tuning for the failed logon alert (shorter window and throttling)

## 🎬 Scenarios

| # | Scenario | Detection coverage (MITRE ATT&CK) | Status |
|---|---|---|---|
| 1 | [Failed vs successful domain logons](scenarios/01-failed-logons.md) | T1110.001 Password Guessing (detection logic) | Done: console simulation |
| 2 | [Account lockout policy and detection](scenarios/02-account-lockout.md) | T1110.001 Password Guessing (detection logic) | Done: console simulation |
| 3 | [Network-based brute force (Kali → WIN11-CL01)](scenarios/03-network-brute-force.md) | T1110.001 Password Guessing (simulated attack) | Done |
| 4 | [Password spraying](scenarios/04-password-spraying.md) | T1110.003 Password Spraying (simulated attack) | Done |
| 5 | [Privileged group membership change](scenarios/05-privileged-group-change.md) | T1098 Account Manipulation (simulated) | Done |

## Setup highlights

### 1. Static IP on the Splunk server (Netplan)
Only the `enp0s8` (host-only) block was added to the Netplan file, with a static address `192.168.56.20/24` and no gateway. `netplan try` was used so a typo rolls back automatically.

### 2. Domain controller
- Installed the AD DS role and promoted DC01 with a new forest `lab.local`.
- Pointed DC01's DNS to itself, and stopped the NAT adapter from registering its address in DNS (see lessons learned).

### 3. Log collection
- Enabled receiving on Splunk port `9997`.
- Installed the Universal Forwarder on DC01 and WIN11-CL01, pointing to `192.168.56.20:9997`.
- Enabled the event log inputs explicitly in `inputs.conf` (Application, Security and System, each with `disabled = 0`).

![Receiving port](scenarios/screenshots/09-receiving-port.png)
![Logs arriving](scenarios/screenshots/11-logs-arriving.png)

## 🔧 Troubleshooting & Lessons Learned

| Problem | Cause | Fix |
|---|---|---|
| Splunk refused to start | Splunk 10 does not run as `root` by default | Ran it as the dedicated `splunk` user and fixed ownership of `/opt/splunk` |
| Forwarder was connected but no Windows events arrived | The event log inputs were not enabled by the installer | Created `inputs.conf` in the forwarder's `etc/system/local` and restarted the service |
| Clients could receive the wrong address for the domain controller | DC01 has two adapters and registered its NAT address (`10.0.2.15`) in DNS | Removed the stale records, stopped DNS registration on the NAT adapter, and limited DNS to listen on the host-only address |
| Forwarder download failed with "connection forcibly closed" | PowerShell 5.1 defaulted to an older TLS version | Forced TLS 1.2 before the download |
| `Account_Name` showed two values in 4625 events | The event contains both the machine account and the target account | Used `mvindex(Account_Name,1)` to get the target account |
| Many logon events from `DWM-*` and `UMFD-*` | Normal virtual accounts created for every interactive session | Excluded them from the search to reduce noise |
| No events from DC01 in Splunk for about 3 days, so the first lockout test showed nothing | The Universal Forwarder service on DC01 had stopped | Restarted the service, confirmed it is set to Automatic, and now check `stats count by host` at the start of each session |
| NetExec SMB attempts failed with "NETBIOS connection timed out" | Windows 11 24H2 / Server 2025 enables mandatory SMB signing and a 2-second delay per failed NTLM attempt by default | Temporarily set `Set-SmbServerConfiguration -InvalidAuthenticationDelayTimeInMs 0` for the test, then restored it to 2000 |
| `Set-NetConnectionProfile` failed: "cannot be changed from DomainAuthenticated" | The network was already correctly classified as domain-trusted, and Windows blocks changing it manually | Not an error to fix — confirmed with `Get-NetConnectionProfile` and skipped the step |
| Several alert/search tests showed "no results" right after performing the action | The event had aged out of the default 15-minute search window before the search ran | Test first with a wider window (60 minutes), then confirm the production alert separately with its real window |

**Takeaways**

1. A successful connection does not mean data is flowing: check the sources, not only the link.
2. The forwarder's own log (`splunkd.log`) is the best starting point when diagnosing.
3. On multi-homed servers, control which addresses DNS registers.
4. Part of a SOC analyst's job is filtering normal noise so the real events stand out.
5. Take a snapshot before any change that is hard to undo (for example, promoting a domain controller).
6. Verify log source health before investigating: a missing event can mean a silent data source, not that nothing happened.

## 🎯 Learning objectives

- Design and document an isolated lab network with static addressing.
- Deploy and manage an Active Directory domain with DNS.
- Collect Windows logs with Splunk Universal Forwarders.
- Read Windows security events and write detection logic in SPL.
- Troubleshoot data-pipeline problems systematically.
