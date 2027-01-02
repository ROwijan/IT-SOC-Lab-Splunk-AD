# 💻 IT Tasks

This file groups the routine IT administration tasks completed on the domain. Unlike the numbered scenarios, these are not paired with a specific SOC detection — they are the day-to-day work that keeps the environment secure and usable, which a SOC analyst's detections ultimately depend on.

## 📋 Password Policy

**Status:** Completed and tested

### 🖇️ Objective

Harden the domain's default password policy and verify it actually rejects weak passwords, not just that the settings display correctly.

### Before

The default policy for a newly created domain:

```
MinPasswordLength PasswordHistoryCount MaxPasswordAge ComplexityEnabled
------------------ --------------------- --------------- -----------------
7                  24                    42.00:00:00     True
```

![Policy before](screenshots/35-password-policy-before.png)

### Changes made

In **Default Domain Policy** → `Computer Configuration → Policies → Windows Settings → Security Settings → Account Policies → Password Policy`:

| Setting | New value |
|---|---|
| Minimum password length | 10 |
| Enforce password history | 5 |
| Maximum password age | 90 days |
| Complexity requirements | Already enabled, left unchanged |

![GPO settings](screenshots/36-password-policy-gpo.png)

**Note on password history:** the default (24) is tuned for large enterprises with many accounts cycling through passwords over years. This lab has a handful of test accounts, so it was deliberately lowered to 5 rather than left at a value sized for an organization this lab doesn't represent.

### After

```powershell
gpupdate /force
Get-ADDefaultDomainPasswordPolicy | Select-Object MinPasswordLength, PasswordHistoryCount, MaxPasswordAge, ComplexityEnabled
```

```
MinPasswordLength PasswordHistoryCount MaxPasswordAge ComplexityEnabled
------------------ --------------------- --------------- -----------------
10                 5                     90.00:00:00     True
```

![Policy after](screenshots/37-password-policy-after.png)

### Verification: does it actually reject a weak password?

```powershell
Set-ADAccountPassword -Identity zaid -NewPassword (ConvertTo-SecureString "abc" -AsPlainText -Force) -Reset
```

```
Set-ADAccountPassword : The password does not meet the length, complexity, or history requirement of the domain.
```

![Weak password rejected](screenshots/38-weak-password-rejected.png)

A strong password for the same account succeeded silently, confirming the policy blocks weak passwords specifically, not password changes in general:

```powershell
Set-ADAccountPassword -Identity zaid -NewPassword (ConvertTo-SecureString "Str0ngP@ssw0rd!" -AsPlainText -Force) -Reset
```

### Lesson

Showing a policy's settings is not the same as proving it works. The weak-password rejection is the evidence that matters here, not the configuration screen alone.

---

## ⏳ User Lifecycle

**Status:** Completed and tested

### Objective

Walk through the routine account management tasks an IT role handles for every employee: onboarding, a password reset, a temporary leave, and an offboarding.

### 1. New hire — create the account

```powershell
$pw = Read-Host -AsSecureString "Password for new hire"
New-ADUser -Name "layla" -SamAccountName layla -UserPrincipalName "layla@lab.local" -Path "OU=LabUsers,DC=lab,DC=local" -AccountPassword $pw -Enabled $true -ChangePasswordAtLogon $true
Get-ADUser layla -Properties Enabled, PasswordExpired | Select-Object Name, Enabled, PasswordExpired
```

`-ChangePasswordAtLogon $true` forces the new user to set their own password on first sign-in, a standard onboarding practice.

![New user created](screenshots/39-new-user-created.png)

**A real obstacle hit here:** an earlier attempt used a password that did not meet the domain's complexity policy (set up in the Password Policy section above). `New-ADUser` created the account anyway, but Active Directory left it **disabled by default** rather than rejecting the creation outright — and `Enable-ADAccount` then failed with the same password-complexity error until the password was reset to a compliant one. This is a useful lesson on its own: a weak password supplied at creation time can silently produce a disabled account instead of a clean failure, so checking `Enabled` after creating any account is worth doing as a habit, not an afterthought.

### 2. Password reset — an employee forgot their password

```powershell
$newpw = Read-Host -AsSecureString "Reset password for layla"
Set-ADAccountPassword -Identity layla -NewPassword $newpw -Reset
Set-ADUser -Identity layla -ChangePasswordAtLogon $true
```

![Password reset](screenshots/40-password-reset.png)

### 3. Disable the account — an employee goes on extended leave

```powershell
Disable-ADAccount -Identity layla
Get-ADUser layla -Properties Enabled | Select-Object Name, Enabled
```

![Account disabled](screenshots/41-account-disabled.png)

**Verification:** attempting to sign in as `layla` on WIN11-CL01 after disabling the account was rejected.

![Disabled login rejected](screenshots/41b-disabled-login-rejected.png)

### 4. Remove the account — the employee leaves the company

```powershell
Remove-ADUser -Identity layla -Confirm:$false
Get-ADUser -Filter "SamAccountName -eq 'layla'"
```

The second command returns nothing, confirming the account no longer exists.

![Account removed](screenshots/42-account-removed.png)

### Lesson

Account creation can "succeed" at the command level while still leaving the account unusable, if a dependent policy (like password complexity) silently blocks a later step such as enabling it. Checking the actual resulting state (`Enabled`, `PasswordExpired`) after every lifecycle action — not just trusting that a command returned without an error — is what catches this kind of gap.

---

## 🫱🏻🫲🏻 Shared Folder with Role-Based Permissions

**Status:** Completed and tested

### Objective

Create a shared folder on DC01 with access controlled by role, using security groups and NTFS permissions, and prove the restriction actually works — not just that it is configured.

### Design

| Item | Value |
|---|---|
| Folder | `C:\Shares\HR` |
| Share name | `HR` |
| Read/write group | `HR-ReadWrite` (member: `ahmad.owijan`) |
| Read-only group | `HR-ReadOnly` (member: `rama.mohamad`) |

### 1. Create the security groups and add members

```powershell
New-ADGroup -Name "HR-ReadWrite" -GroupScope Global -GroupCategory Security -Path "OU=LabUsers,DC=lab,DC=local"
New-ADGroup -Name "HR-ReadOnly" -GroupScope Global -GroupCategory Security -Path "OU=LabUsers,DC=lab,DC=local"
Add-ADGroupMember -Identity "HR-ReadWrite" -Members ahmad.owijan
Add-ADGroupMember -Identity "HR-ReadOnly" -Members rama.mohamad
```

![Security groups created](screenshots/43-security-groups-created.png)

### 2. Create the folder and set NTFS permissions

Inheritance was removed first, to control access explicitly rather than relying on default parent permissions:

```powershell
$path = "C:\Shares\HR"
New-Item -ItemType Directory -Path $path
icacls $path /inheritance:r
icacls $path /grant "LAB\HR-ReadWrite:(OI)(CI)M"
icacls $path /grant "LAB\HR-ReadOnly:(OI)(CI)RX"
icacls $path /grant "LAB\Domain Admins:(OI)(CI)F"
```

`M` = Modify (read, write, change), `RX` = Read & Execute, `F` = Full Control.

![NTFS permissions](screenshots/44-ntfs-permissions.png)

### 3. Share the folder over the network

```powershell
New-SmbShare -Name "HR" -Path "C:\Shares\HR" -FullAccess "LAB\Domain Admins" -ChangeAccess "LAB\HR-ReadWrite" -ReadAccess "LAB\HR-ReadOnly"
```

Share permissions are a second layer on top of NTFS permissions; the effective access is always the **more restrictive** of the two.

### 4. Test from the client (WIN11-CL01)

`runas` was used to run PowerShell as each test account without switching the full Windows session:

```powershell
runas /user:LAB\ahmad.owijan powershell
```

**`ahmad.owijan` (HR-ReadWrite) — write succeeds:**
```powershell
New-Item -ItemType File -Path "\\192.168.56.10\HR\test-readwrite.txt"
```

![Read-write success](screenshots/45-readwrite-success.png)

**`rama.mohamad` (HR-ReadOnly) — write is denied:**
```powershell
runas /user:LAB\rama.mohamad powershell
New-Item -ItemType File -Path "\\192.168.56.10\HR\test-readonly.txt"
```

```
New-Item : Access to the path '\\192.168.56.10\HR\test-readonly.txt' is denied.
```

![Read-only write denied](screenshots/46-readonly-denied.png)

**`rama.mohamad` — read still works**, confirming the restriction is specifically on writing, not all access:
```powershell
Get-ChildItem \\192.168.56.10\HR
```

![Read-only read succeeds](screenshots/46b-readonly-read-success.png)

## Observations and lessons learned

1. **Access by hostname failed where access by IP succeeded.** `\\DC01\HR\...` failed with "The network name cannot be found", while `\\192.168.56.10\HR\...` worked immediately. `Test-NetConnection DC01 -Port 445` showed the connection resolving to an IPv6 link-local address (`fe80::...`) instead of the expected IPv4 path — likely because IPv6 was being preferred for name resolution on an isolated host-only network with no real IPv6 routing between the VMs. Using the IPv4 address directly avoided the issue.
2. **Share permissions and NTFS permissions both apply, and the stricter one wins.** Setting NTFS to Modify for a group is not enough on its own if the share-level permission for that group is more restrictive (or vice versa).
3. **`runas` is a fast way to test as a different user** without a full sign-out/sign-in cycle, which matters when testing several accounts back to back.
4. **A denial should always be paired with a success test for the same restriction** (read still works for the read-only group) — otherwise a "deny" result could just as easily mean something is broken rather than working as intended.

---

## Domain Controller Backup and Restore

**Status:** Completed and tested

### Objective

Back up DC01's system state and prove recovery actually works, using a deliberately deleted Active Directory object rather than a full, riskier system-state restore.

### Why a full restore was not performed

A complete system state recovery requires rebooting DC01 into **Directory Services Restore Mode (DSRM)**, a specialized recovery boot mode. That process can temporarily disrupt the domain and carries real risk even with a VirtualBox snapshot as a fallback. Instead, a more common and safer real-world scenario was used: **AD Recycle Bin**, which recovers an individual deleted object without touching the rest of the domain controller. The full backup itself is still taken and documented, as the deeper line of defense a real DC would also need.

### 1. Add and prepare a dedicated backup disk

`Windows Server Backup` cannot target the same disk as the OS for a system-state backup, so a second virtual disk was added in VirtualBox and initialized on DC01:

```powershell
Get-Disk
Initialize-Disk -Number 1 -PartitionStyle GPT
New-Partition -DiskNumber 1 -UseMaximumSize -DriveLetter G
Format-Volume -DriveLetter G -FileSystem NTFS -NewFileSystemLabel "Backup"
```

**Obstacle hit:** the first attempt used drive letter `E`, which failed with *"The requested access path is already in use."* `Get-Volume` showed three leftover VirtualBox Guest Additions CD-ROM drives occupying `D`, `E`, and `F` from earlier sessions. Drive `G` was free and used instead.

![Backup disk initialized](screenshots/47-backup-disk-initialized.png)

### 2. Install the backup feature and enable AD Recycle Bin

```powershell
Install-WindowsFeature -Name Windows-Server-Backup
Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target 'lab.local' -Confirm:$false
Get-ADOptionalFeature -Filter 'Name -eq "Recycle Bin Feature"' | Select-Object Name, EnabledScopes
```

AD Recycle Bin cannot be disabled once enabled, so this was a deliberate, one-way step.

![Recycle Bin enabled](screenshots/48-recycle-bin-enabled.png)

### 3. Back up the system state

```powershell
wbadmin start systemstatebackup -backupTarget:G: -quiet
```

![Backup completed](screenshots/49-backup-completed.png)

```powershell
wbadmin get versions
```

![Backup versions](screenshots/49b-backup-versions.png)

### 4. Simulate an accidental deletion and restore it

```powershell
New-ADUser -Name "hiba" -SamAccountName hiba -Path "OU=LabUsers,DC=lab,DC=local" -Enabled $false
Get-ADUser hiba
```

![Test object created](screenshots/50-test-user-for-deletion.png)

```powershell
Remove-ADObject -Identity (Get-ADUser hiba).DistinguishedName -Confirm:$false
Get-ADUser -Filter "SamAccountName -eq 'hiba'"
```

The second command returns nothing, confirming the object is gone.

![Object deleted](screenshots/51-accidentally-deleted.png)

```powershell
Get-ADObject -Filter "SamAccountName -eq 'hiba'" -IncludeDeletedObjects | Restore-ADObject
Get-ADUser hiba
```

![Object restored](screenshots/52-object-restored.png)

## Observations and lessons learned

1. **A backup and AD Recycle Bin solve different problems.** The system-state backup protects against losing the domain controller entirely; AD Recycle Bin protects against the far more common case of someone deleting the wrong object. Both matter, and neither replaces the other.
2. **Leftover virtual media can silently claim drive letters.** Three stale Guest Additions CD-ROM mounts from earlier sessions blocked the expected drive letter; checking `Get-Volume` before assuming a letter is free avoided a repeated failure.
3. **AD Recycle Bin is a one-way switch.** Enabling it is a deliberate decision with no native way back, which is itself worth knowing before doing it on a production domain.
