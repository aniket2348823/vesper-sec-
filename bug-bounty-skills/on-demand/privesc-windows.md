---
name: privesc-windows
description: "Authorized defensive Windows least-privilege & endpoint-hardening auditing: service-account ACLs, quoted executable paths, LSA Protection, Credential Guard, and AppLocker/WDAC posture reviews."
---

# Defensive Windows Least-Privilege & Service Hardening Auditor

> **Filename & Change-Window Note**: Retained as `privesc-windows.md` for backward compatibility; this guide covers **defensive Windows service-ACL & endpoint hardening auditing**. Run only read-only PowerShell queries during audit; apply `icacls`/service remediation strictly in approved change windows.

Use this skill ONLY for **authorized Windows desktop/server hardening reviews, installer security audits, or explicitly in-scope enterprise configuration assessments**. (Note: standard remote web/API bug bounty programs exclude local host privilege-escalation testing — confirm scope explicitly before auditing any Windows host.)

## 1. Scope & Non-Destructive Guardrails

- Execute posture audits **strictly on explicitly authorized test VMs or staging hosts** using read-only PowerShell inspection commands.
- **Never** dump credentials/SAM/LSASS, disable Defender/AMSI/ETW, alter registry run keys, or modify production Windows service permissions. Capture minimal read-only ACL/configuration evidence proving the least-privilege defect and stop immediately.

## 2. Windows Service & Endpoint Hardening Audit Matrix

| Control Surface | What to Audit (Read-Only) | Expected Hardened Baseline |
|---|---|---|
| **Windows Service Identities** | Are third-party desktop/application services running as `LocalSystem` when a dedicated virtual account (`NT SERVICE\AppName`) or `NetworkService` suffices? | Least-privilege dedicated service account + explicit `SERVICE_SID_TYPE_RESTRICTED` |
| **Service Binary & Directory ACLs** | Can `Users`, `Authenticated Users`, or `Everyone` modify the service executable, its parent directory, or registry key under `HKLM\SYSTEM\CurrentControlSet\Services`? | Write/Modify restricted strictly to `SYSTEM`, `Administrators`, and `TrustedInstaller` |
| **Quoted Service & Scheduled-Task Paths** | Are service `ImagePath` strings containing spaces properly wrapped in quotes? | Every executable path containing spaces explicitly quoted (`"C:\Program Files\Vendor\svc.exe"`) |
| **Installer & Updater Permissions** | Does a privileged background updater load DLLs, scripts, or update packages from user-writable directories (`%TEMP%`, `%LOCALAPPDATA%`, `C:\ProgramData\...`)? | Privileged updaters verify Authenticode signatures and read only admin-locked directories |
| **Credential & Kernel Protections** | Are **Credential Guard**, **LSA Protection (`RunAsPPL`)**, and **HVCI (Memory Integrity)** enabled on enterprise endpoints? | Enabled via GPO/Intune MDM baseline |
| **Application Control (WDAC / AppLocker)** | Are execution allowlists enforced in `Enforce` mode rather than `AuditOnly` on locked-down workstations? | Signed/hash-based WDAC or AppLocker allowlist excluding user-writable paths |

## 3. Safe Read-Only PowerShell Posture Audit Commands

```powershell
# 1. Audit third-party services running as LocalSystem with unquoted paths containing spaces (read-only)
Get-CimInstance Win32_Service |
  Where-Object { $_.PathName -and $_.PathName -notmatch '^\s*"' -and $_.PathName -match ' ' -and $_.PathName -notmatch '^C:\\Windows\\' } |
  Select-Object Name, StartName, State, PathName | Format-Table -AutoSize

# 2. Inspect effective NTFS ACLs on an in-scope application installation directory (read-only)
Get-Acl "C:\Program Files\InScopeApp" |
  Select-Object -ExpandProperty Access |
  Where-Object { $_.IdentityReference -match 'Users|Everyone' -and $_.FileSystemRights -match 'Write|Modify|FullControl' } |
  Format-Table IdentityReference, FileSystemRights, AccessControlType

# 3. Verify Credential Guard & LSA Protection status (read-only)
Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard |
  Select-Object SecurityServicesConfigured, SecurityServicesRunning
```

## 4. Deep Windows Installer, DLL Search-Order & Scheduled-Task Audit Checklist

Many legitimate desktop bug-bounty programs (browsers, VPN clients, enterprise agents, IDEs, cloud sync apps) pay **High/Critical** bounties for local privilege-escalation flaws introduced by their **own privileged Windows service or MSI installer** (distinct from general OS hardening):

| Product Surface | What to Audit on a Clean Default Install | Secure Engineering Standard |
|---|---|---|
| **MSI Repair & Custom Actions** | Does an MSI installer invoke `CustomAction` scripts (`PowerShell`/`cmd`/`exe`) as `SYSTEM` from user-writable `%TEMP%` or allow `AlwaysInstallElevated`? | Never execute scripts from `%TEMP%` as `SYSTEM`; validate all paths under locked `%ProgramFiles%`; keep `AlwaysInstallElevated = 0` |
| **DLL Search-Order Hijacking** | Does a `SYSTEM` service attempt to load missing optional DLLs from user-writable directories (`C:\ProgramData\App`, `%PATH%` entries) as observed in Procmon? | Call `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` and link with `/DEPENDENTLOADFLAG:0x800` |
| **Named Pipe & Local RPC Security** | Do privileged Windows services expose Named Pipes (`\\.\pipe\AppService`) or localhost HTTP/RPC servers with permissive `Everyone` DACLs and zero caller-SID validation? | Apply explicit SDDL DACLs restricting pipe access to authorized groups/SIDs and validate client impersonation levels |
| **Scheduled Tasks Running as `SYSTEM`** | Does a product-installed Scheduled Task run a script or binary located in a user-writable folder? | Store all scheduled-task binaries inside admin-only `C:\Program Files\` with strict `RX` ACLs for standard `Users` |
| **Privileged File Operations (Symlink / Junction)** | Does a `SYSTEM` updater or log-rotator write, delete, or `icacls` files inside user-writable `%LOCALAPPDATA%` / `C:\ProgramData` without impersonating the user? | Impersonate the calling user token (`ImpersonateLoggedOnUser`) before touching any user-writable directory, or use `FILE_FLAG_OPEN_REPARSE_POINT` |

## 5. Additional Safe Read-Only Audit & Remediation Scripts

```powershell
# Audit Scheduled Tasks installed outside \Microsoft\ running as SYSTEM (read-only)
Get-ScheduledTask |
  Where-Object { $_.TaskPath -notlike "\Microsoft\*" -and $_.Principal.UserId -match "SYSTEM|NT AUTHORITY" } |
  ForEach-Object {
    [PSCustomObject]@{
      TaskName = $_.TaskName
      RunAs    = $_.Principal.UserId
      Execute  = ($_.Actions | Select-Object -First 1).Execute
      Args     = ($_.Actions | Select-Object -First 1).Arguments
    }
  } | Format-Table -AutoSize
```

```powershell
# Concrete Remediation: Lock Down Application Service Directory ACLs (Disable Inheritance + Admin-Only Write)
$AppDir = "C:\Program Files\InScopeApp"
icacls $AppDir /inheritance:d
icacls $AppDir /remove:g "Users" "Authenticated Users" "Everyone"
icacls $AppDir /grant:r "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" "BUILTIN\Users:(OI)(CI)RX"
```

## 6. Concrete Remediation Guidelines

- Lock down every service installation directory (`icacls` / MSI WiX installer permissions) so standard `Users` receive `Read & Execute` (`RX`) only — never `Modify` (`M`) or `Write` (`W`).
- Configure third-party services to run as a dedicated low-privilege virtual account (`NT SERVICE\<ServiceName>`) with minimal privileges rather than `LocalSystem`.
- Enforce cryptographic Authenticode signature validation on all plugins, extensions, and auto-updater artifacts prior to loading, and impersonate the calling user whenever performing file operations in user-writable folders.

## 7. Auto-Reject Informative Filter

Do **NOT** submit to remote bug-bounty programs:
- Local Windows misconfigurations requiring pre-existing Administrator privileges to alter (no privilege boundary crossed).
- Missing enterprise GPO settings on a researcher's own personal test laptop (must belong to the target product's installer/service, not the OS default).
- Unquoted paths inside non-writable `C:\Program Files\` where a standard user cannot create a binary in `C:\` or `C:\Program Files\` (no exploitable write primitive = **FALSE POSITIVE**!).

## 8. Formal Standards Mapping & Mandatory Verification Handoff

- **Standards**: `CIS Microsoft Windows Benchmark`, `NIST SP 800-53` (`AC-6` Least Privilege, `CM-6` Configuration Settings), `Microsoft SDL (Windows Service & Installer Hardening)`, `CWE-269` (Improper Privilege Management), `CWE-427` (Uncontrolled Search Path / DLL Hijacking), `CWE-428` (Unquoted Search Path), `CWE-732` (Incorrect Permission Assignment), `FIRST CVSS v4.0`.
- **Mandatory Handoff**: Confirm exact non-admin ACL/service exposure on a clean default installation of the in-scope product via `bug-bounty-skills/core/poc-validator.md` (`fp-check`), then document exact service/ACL evidence and MSI/permission remediation in `bug-bounty-skills/core/report-generator.md`.

## 9. Worked Desktop Service & MSI Installer Hardening Case Study

1. **Clean Test-VM Setup**: Install the latest shipping release of an in-scope Windows desktop application on a clean, isolated Windows test VM using default installation options.
2. **Read-Only Service & ACL Audit**:
   - Run `Get-CimInstance Win32_Service` and identify the application background updater service (`InScopeAppUpdater`) running as `LocalSystem`.
   - Run `Get-Acl` on `C:\ProgramData\InScopeApp\updates\` and `C:\Program Files\InScopeApp\plugins\`.
   - Audit reveals `BUILTIN\Users` holds `Modify` (`M`) permissions on `C:\ProgramData\InScopeApp\plugins\` (`CWE-732`), and the `LocalSystem` updater loads unsigned DLL plugins from that directory on service startup (`CWE-427`).
3. **Boundary & Impact Confirmation (Zero Destructive Actions)**:
   - Confirm via read-only ACL inspection and Process Monitor (`Procmon`) filtering on `InScopeAppUpdater.exe` that a standard non-administrator user account has write rights to the exact DLL search path queried by the `LocalSystem` service — proving a genuine local privilege-escalation boundary defect inside the vendor product installer!
4. **Actionable Developer Fix Provided**:
   - Move plugin storage into admin-locked `C:\Program Files\InScopeApp\plugins\` with explicit `icacls` DACLs (`Users:RX`, `Administrators:F`, `SYSTEM:F`).
   - Enforce Authenticode digital signature verification (`WinVerifyTrust`) before calling `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`.
   - Downgrade the updater service identity from `LocalSystem` to a dedicated virtual account (`NT SERVICE\InScopeAppUpdater`) with minimal privileges.

## 10. Windows Desktop Product Hardening Audit Checklist
- [ ] All installed services run under least-privilege virtual/service accounts rather than `LocalSystem` where possible.
- [ ] Every service executable, quoted `ImagePath`, plugin directory, and scheduled-task binary resides in admin-only `%ProgramFiles%` with zero `Users:Modify/Write` ACLs.
- [ ] Privileged updaters verify Authenticode signatures and impersonate the calling user before touching `%TEMP%`, `%LOCALAPPDATA%`, or `C:\ProgramData`.
- [ ] Named Pipes and local IPC/RPC listeners enforce explicit SDDL DACLs restricting unauthorized local users.
- [ ] Clean uninstall & upgrade cycles preserve locked directory DACLs without reverting to permissive inherited `ProgramData` permissions.
- [ ] Enterprise workstations verify Credential Guard, LSA Protection (`RunAsPPL`), HVCI, and Enforced WDAC/AppLocker policies via read-only MDM compliance checks.

## 11. Windows Privilege & Service Hardening Verification Matrix

| Verification Target | Read-Only Inspection Tool / Cmdlet | Passing Hardened Criteria |
|---|---|---|
| **Service Accounts & Paths** | `Get-CimInstance Win32_Service` | Dedicated virtual/low-priv account; quoted `PathName` inside `%ProgramFiles%` |
| **Install Directory DACLs** | `Get-Acl` / `icacls "C:\Program Files\App"` | `SYSTEM:F`, `Administrators:F`, `Users:RX` — zero `Modify`/`Write` for standard users |
| **Scheduled Tasks** | `Get-ScheduledTask` | Zero `SYSTEM`-run scripts or binaries located in user-writable directories |
| **Named Pipe / IPC DACLs** | AccessChk (`accesschk.exe -accepteula -q \pipe\*`) | Explicit SDDL restricting non-admin write/control access on privileged pipes |
| **Endpoint Guardrails** | `Get-CimInstance Win32_DeviceGuard` | Credential Guard, HVCI, and `RunAsPPL` (LSA Protection) active on enterprise endpoints |

Always record the exact Windows build (`[System.Environment]::OSVersion.Version`), product installer version, and whether UAC was at default settings when documenting Windows installer or service ACL findings.

## Output Format

- Report bounded scope & ROE authority, exact affected component/version, redacted read-only or benign verification evidence (with expected vs. observed results), root-cause CWE/standard mapping, concrete remediation diff, and `fp-check` verification status.

## Behavioral Rules & Authoritative References

1. **Guardrails first, non-destructive default.** Confirm written authorization before any check and never mutate production state during read-only audits.
2. **Redact all secrets & PII.** Replace tokens, cookies, and private identifiers with `<REDACTED>` before saving evidence.
3. **Mandatory `fp-check` handoff.** Validate every candidate finding via `bug-bounty-skills/core/poc-validator.md` before drafting with `bug-bounty-skills/core/report-generator.md`.
4. **Authoritative References**: [CIS Microsoft Windows Benchmark](https://www.cisecurity.org/benchmark/microsoft_windows_desktop), [Microsoft SDL](https://www.microsoft.com/en-us/securityengineering/sdl/), [NIST SP 800-53 AC-6](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), [CWE-427](https://cwe.mitre.org/data/definitions/427.html), [CWE-732](https://cwe.mitre.org/data/definitions/732.html).

---
## Worked Example & Executable Offline Fixture

### Worked Redacted Example (Read-Only Windows Service Path & ACL Audit)
- **Observation:** Read-only PowerShell audit on an authorized staging Windows host identified service `AppUpdaterSvc` with an unquoted path containing spaces (`C:\Program Files\App Suite\updater.exe`) where `Users` lacked write access to `C:\Program Files\` (so lower real-world risk, noted accurately without severity inflation) plus `AlwaysInstallElevated=0` verified compliant.

### Executable Offline Unquoted Service Path Auditor (Self-Tested)
```python
def is_unquoted_service_path_with_spaces(image_path: str) -> bool:
    p = image_path.strip()
    if p.startswith('"'):
        return False
    exe_part = p.split(".exe")[0] + ".exe" if ".exe" in p.lower() else p
    return " " in exe_part

assert is_unquoted_service_path_with_spaces(r"C:\Program Files\Vendor App\svc.exe -run") is True
assert is_unquoted_service_path_with_spaces(r'"C:\Program Files\Vendor App\svc.exe" -run') is False
```
