---
name: privesc-linux
description: "Authorized defensive Linux least-privilege & service-hardening auditing: systemd sandboxing, sudoers/SUID/POSIX capability posture reviews, cron/file-ACL checks, and CIS-aligned remediation."
---

# Defensive Linux Least-Privilege & Service Hardening Auditor

> **Filename & Change-Window Note**: Retained as `privesc-linux.md` for backward compatibility; this guide covers **defensive Linux least-privilege & service hardening auditing**. Run only read-only checks during audit; apply `systemd`/`sysctl` remediation strictly in approved change windows.

Use this skill ONLY for **authorized Linux host-hardening reviews, PaaS/container build-image audits, or explicitly in-scope OS configuration assessments**. (Note: standard remote web/API bug bounty programs do not include local host privilege-escalation testing — always confirm scope before running any host audit.)

## 1. Scope & Non-Destructive Guardrails

- Run host posture checks **strictly on explicitly authorized audit hosts, staging VMs, or local container images** — never modify `/etc/sudoers`, system binaries, systemd unit files, or kernel settings during an assessment.
- Gather strictly **read-only configuration evidence** showing exact least-privilege violations (service identity, file ACL, effective capability set) and stop immediately once the misconfiguration is documented.

## 2. Linux Least-Privilege & Hardening Audit Matrix

| Control Surface | What to Audit (Read-Only) | Expected Hardened Baseline |
|---|---|---|
| **Service Accounts & Systemd Units** | Are network-facing daemons running as `root` instead of dedicated unprivileged users? Do units apply systemd sandboxing? | Dedicated non-login user + `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `CapabilityBoundingSet=` |
| **File & Script Ownership (`cron`, timers, init)** | Are root-executed cron jobs, systemd `ExecStart` targets, or sourced scripts writable by non-root users or groups? | Owned by `root:root` with mode `0644` (configs) or `0755` (executables), zero world/group write bits |
| **SUID / SGID & POSIX Capabilities** | Are unnecessary SUID binaries or broad capabilities (`cap_sys_admin`, `cap_dac_override`, `cap_setuid`, `cap_net_admin`) present in the OS or container image? | Strip all non-essential SUID/SGID bits and drop Linux capabilities (`CAP_DROP=ALL`) |
| **`sudoers` Policy Hygiene** | Are `NOPASSWD` entries overly broad (`ALL`, wildcard paths, editors/interpreters that spawn shells) or missing `env_reset` / `secure_path`? | Explicit full-path allowlists with strict arguments, `Defaults use_pty,env_reset,secure_path`, zero wildcard argument injection |
| **Sensitive Credential & Socket Permissions** | Are Docker sockets (`/var/run/docker.sock`), SSH keys, `.env` files, or DB configs readable by unprivileged users or broad groups? | Mode `0600` owned strictly by the single service user requiring access |
| **Kernel & Runtime Protections** | Verify `ASLR` (`randomize_va_space=2`), `ptrace_scope>=1`, `kptr_restrict>=1`, and active MAC (`AppArmor`/`SELinux`) | Enforcing MAC profile + hardened sysctl baseline (CIS Linux Benchmark) |

## 3. Safe Read-Only Linux Posture Audit Commands

```bash
# 1. Inspect systemd service hardening exposure scores (read-only built-in audit!)
systemd-analyze security

# 2. Check non-standard SUID/SGID binaries and POSIX file capabilities (read-only)
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | sort
getcap -r / 2>/dev/null

# 3. Check world-writable files/directories outside sticky /tmp paths (read-only)
find /etc /usr/local /opt -xdev -type f -perm -0002 2>/dev/null

# 4. Inspect kernel hardening sysctl flags (read-only)
sysctl kernel.randomize_va_space kernel.yama.ptrace_scope kernel.kptr_restrict fs.protected_symlinks fs.protected_hardlinks
```

## 4. Deep Container Image, Cron, PATH & Mount-Namespace Hardening Checklist

When auditing Linux servers, CI runners, or PaaS container images, systematically verify these high-impact least-privilege boundaries:

| Audit Surface | What to Inspect (Read-Only) | Secure CIS / NIST Standard |
|---|---|---|
| **Dockerfile / Container User** | Does the image omit a non-root `USER` instruction or mount host `/var/run/docker.sock` into application containers? | Explicit non-root UID (`>= 10000`), `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `CAP_DROP=ALL` |
| **Cron & Systemd Timer Targets** | Are `/etc/cron*`, `/var/spool/cron`, or systemd timer scripts/directories writable by non-root accounts, or using relative `PATH` binaries? | Absolute binary paths (`/usr/bin/...`), `root:root` ownership, mode `0600`/`0644`/`0755`, zero group/world write |
| **Shared Libraries & `LD_PRELOAD` / `RPATH`** | Do privileged binaries specify writable `RPATH`/`RUNPATH` directories, or does `sudoers` preserve `LD_PRELOAD`/`LD_LIBRARY_PATH`? | Remove `env_keep` for loader variables; audit ELF `RPATH` with `readelf -d`; enforce `Defaults env_reset` |
| **Mount Options (`/tmp`, `/var/tmp`, `/dev/shm`)** | Are temporary filesystems mounted without `noexec,nosuid,nodev`? | Enforce `nodev,nosuid,noexec` on `/tmp`, `/var/tmp`, and `/dev/shm` per CIS Linux Benchmark §1.1 |
| **SSH & Pam / Auth Hardening** | Are `PermitRootLogin no`, `PasswordAuthentication no`, strict `AllowUsers`/`AllowGroups`, and `0600` key permissions enforced? | Key-based auth only, MFA/hardware-key bastion, zero direct root SSH |
| **Auditd & Kernel Telemetry** | Are privilege-boundary changes (`/etc/sudoers`, `/etc/passwd`, `execve` as root) logged via `auditd` and forwarded off-host? | Immutable `auditd` rules (`-e 2`) forwarding to remote SIEM |

## 5. Hardened Systemd Service & Sysctl Remediation Templates

```ini
# /etc/systemd/system/app-worker.service — CIS & NIST SP 800-123 hardened service unit
[Service]
User=app-worker
Group=app-worker
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ReadOnlyPaths=/
ReadWritePaths=/var/lib/app-worker
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallFilter=@system-service
```

```ini
# /etc/sysctl.d/99-hardening.conf — Defensive Kernel Hardening Baseline
kernel.randomize_va_space = 2
kernel.yama.ptrace_scope = 1
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
```

```bash
# Read-only audit of mount flags, sudoers defaults, and timer targets
mount | grep -E ' on /(tmp|var/tmp|dev/shm) '
systemctl list-timers --all --no-pager | head -n 30
```

## 6. Auto-Reject Informative Filter

Do **NOT** submit to remote bug-bounty programs:
- Local Linux configuration findings from ephemeral single-tenant playgrounds where tenant root is documented as intended.
- Missing CIS hardening tweaks that have no reachable unprivileged entry path in the target's threat model.
- Standard OS-required SUID binaries (`passwd`, `su`, `sudo`) when properly patched and configured per vendor defaults.

## 7. Formal Standards Mapping & Mandatory Verification Handoff

- **Standards**: `CIS Distribution Independent Linux Benchmark`, `NIST SP 800-123` (Guide to General Server Security), `NIST SP 800-53` (`AC-6` Least Privilege, `CM-7` Least Functionality), `CWE-250` (Execution with Unnecessary Privileges), `CWE-269` (Improper Privilege Management), `CWE-732` (Incorrect Permission Assignment for Critical Resource), `FIRST CVSS v4.0`.
- **Mandatory Handoff**: Confirm exact effective permissions for the actual running service identity via `bug-bounty-skills/core/poc-validator.md` (`fp-check`), then document affected unit/file paths and exact hardened configuration diffs in `bug-bounty-skills/core/report-generator.md`.

## 8. Worked Linux Service Hardening Audit Case Study (Authorized Staging Host)

1. **Baseline Read-Only Assessment**: Run `systemd-analyze security` on an authorized staging Linux server hosting an in-scope SaaS worker service. The command flags `app-importer.service` with exposure score `9.6 UNSAFE`.
2. **Root-Cause Inspection (Zero Modifications)**:
   - `systemctl cat app-importer.service` reveals the service runs as `User=root`, lacks `NoNewPrivileges=yes`, and executes `/opt/importer/run.sh`.
   - `ls -la /opt/importer/run.sh` shows ownership `root:deploy` with permissions `-rwxrwxr-x` — granting write access to any account in the non-root `deploy` group (`CWE-732`).
   - `find /etc/cron.d -ls` also confirms a root cron entry invokes a helper script without an absolute path.
3. **Risk & Trust-Boundary Verification**:
   - Verify whether any unprivileged application/CI user belongs to `deploy` (`getent group deploy`). If yes, a compromise of that low-privilege service immediately escalates to `root` (`CWE-250` + `CWE-269`).
4. **Actionable Engineering Remediation Delivered**:
   - Reassign `app-importer.service` to dedicated unprivileged user `app-importer` (`User=app-importer`), apply the CIS/NIST systemd sandbox directives (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=`), lock `/opt/importer/` to `root:root 0755`, and re-run `systemd-analyze security` to confirm the exposure score drops below `2.0 OK`.

## 9. CIS & NIST Linux Host Hardening Verification Checklist
- [ ] Every network-facing daemon runs under a dedicated unprivileged account with `nologin` shell.
- [ ] `systemd-analyze security` shows hardened scores (`< 3.0`) on all custom application units.
- [ ] Zero non-essential SUID/SGID binaries and zero broad POSIX capabilities (`cap_sys_admin`, `cap_dac_override`) in host or container images.
- [ ] `/etc/sudoers` and `/etc/sudoers.d/*` enforce `Defaults env_reset,use_pty,secure_path` with zero wildcard or shell-escape `NOPASSWD` entries.
- [ ] All root-executed cron jobs, systemd timers, and library search paths are owned strictly by `root:root` with zero group/world write permissions.
- [ ] Kernel sysctl baseline (`ASLR=2`, `ptrace_scope>=1`, `protected_symlinks=1`, `protected_hardlinks=1`) and enforcing AppArmor/SELinux profiles verified active.

## 10. Post-Hardening Verification Evidence Pack
Before signing off any Linux host-hardening remediation, verify all four objective outputs cleanly on the patched image: (1) `systemd-analyze security <unit>` shows hardened score `< 3.0`, (2) `ps -eo user,group,comm` confirms zero application workers running as `root`, (3) `getcap -r /` shows zero unexpected capabilities, and (4) application health checks pass with `ProtectSystem=strict` and `NoNewPrivileges=yes` enabled. Also confirm container images set `USER 10001:10001` and `readOnlyRootFilesystem: true` in deployment manifests.

## 11. Container vs. Bare-Metal Linux Hardening Quick Matrix

| Security Control | Bare-Metal / VM Linux Server | Hardened Production Container Image |
|---|---|---|
| **Runtime Identity** | Dedicated systemd `User=app-worker` with `/usr/sbin/nologin` | `USER 10001:10001` in Dockerfile + `runAsNonRoot: true` in PodSpec |
| **Filesystem Integrity** | `ProtectSystem=strict`, `ReadOnlyPaths=/`, `nodev,nosuid,noexec` mounts | `readOnlyRootFilesystem: true` + distroless/minimal base image without shell/package managers |
| **Capabilities & Syscalls** | `CapabilityBoundingSet=`, `NoNewPrivileges=yes`, `SystemCallFilter=@system-service` | `capabilities.drop: ["ALL"]`, `allowPrivilegeEscalation: false`, `RuntimeDefault` seccomp profile |
| **Secret Storage** | Root-only `0600` keyfiles injected via systemd `LoadCredential=` | Ephemeral CSI Secrets Store / KMS-backed runtime mounts (never baked into image layers) |
| **Telemetry & Alerting** | Immutable `auditd` rules forwarding privilege-change events to remote SIEM | Runtime eBPF/Falco policy alerting on unexpected `execve`, package install, or root shell spawns |

Always document exact kernel version (`uname -r`), distro release (`/etc/os-release`), and package patch level alongside every Linux hardening finding so operations teams can verify applicability immediately. Also include the exact effective user/group context (`id`), parent systemd unit or Kubernetes `SecurityContext` block, and a read-only before/after verification command so platform engineers can confirm the hardening patch deterministically without disrupting production workloads.

## Output Format

- Report bounded scope & ROE authority, exact affected component/version, redacted read-only or benign verification evidence (with expected vs. observed results), root-cause CWE/standard mapping, concrete remediation diff, and `fp-check` verification status.

## Behavioral Rules & Authoritative References

1. **Guardrails first, non-destructive default.** Confirm written authorization before any check and never mutate production state during read-only audits.
2. **Redact all secrets & PII.** Replace tokens, cookies, and private identifiers with `<REDACTED>` before saving evidence.
3. **Mandatory `fp-check` handoff.** Validate every candidate finding via `bug-bounty-skills/core/poc-validator.md` before drafting with `bug-bounty-skills/core/report-generator.md`.
4. **Authoritative References**: [CIS Linux Benchmarks](https://www.cisecurity.org/cis-benchmarks), [NIST SP 800-123](https://csrc.nist.gov/pubs/sp/800/123/final), [NIST SP 800-53 AC-6](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final), [CWE-250](https://cwe.mitre.org/data/definitions/250.html), [CWE-732](https://cwe.mitre.org/data/definitions/732.html).

---
## Worked Example & Executable Offline Fixture

### Worked Redacted Example (Read-Only `systemd` Unit Hardening Audit)
- **Observation:** Read-only `systemd-analyze security api-worker.service` scored `8.7 EXPOSED` (running as `root` with `PrivateTmp=no`, `NoNewPrivileges=no`, and world-writable `/opt/app/plugins`). Delivered concrete hardened unit drop-in for scheduled change-window deployment.

### Executable Offline `systemd` Service Security Posture Auditor (Self-Tested)
```python
REQUIRED_DIRECTIVES = ("NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes")

def audit_systemd_unit(unit_text: str) -> list[str]:
    missing = [d for d in REQUIRED_DIRECTIVES if d not in unit_text]
    if "User=root" in unit_text or "User=" not in unit_text:
        missing.append("non-root-User-required")
    return missing

bad_unit = "[Service]\nExecStart=/usr/bin/app\n"
good_unit = "[Service]\nUser=appuser\nNoNewPrivileges=yes\nProtectSystem=strict\nPrivateTmp=yes\n"
assert len(audit_systemd_unit(bad_unit)) == 4
assert audit_systemd_unit(good_unit) == []
```
