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

**Status:** Not started yet

*(To be added: creating a new user, resetting a password, disabling an account, and removing one — the day-to-day account management tasks every IT role includes.)*

---

## Shared Folder with Role-Based Permissions

**Status:** Not started yet

*(To be added: a shared folder with NTFS permissions scoped by security group, so only the right users can read or write to it.)*

---

## Domain Controller Backup and Restore

**Status:** Not started yet

*(To be added: backing up DC01's system state and restoring from it, to show recovery works, not just that a backup file exists.)*
