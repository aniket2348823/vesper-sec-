---
name: scada-ics-ot
description: "Safety-first OT/ICS governance and passive defensive assurance: operator authority, safety holds, Purdue-model zone and conduit review, IEC 62443 and NIST SP 800-82 alignment, remote-access governance, asset inventory, and incident handoff."
---

# OT/ICS Safety-First Governance & Passive Defensive Assurance

Use this skill ONLY for **offline, operator-authorized review of OT/ICS documentation, sanitized inventory exports, and passive assurance artifacts**. It is **not** a live offensive playbook: it never authorizes contact with operational technology, and every action is passive, read-only, and subordinate to the site operator's safety authority.

## 1. Scope & Non-Destructive Guardrails

- **Operator authority.** The site operator is sole authority for operating state, safety restrictions, review windows, and release decisions. Documents never authorize a live assessment. Require written approval naming site, safety role, review window, approved revisions, and offline location.
- **Forbidden actions.** Never perform active scanning, probing, or any command against PLC, RTU, HMI, historian, engineering workstation, or safety system. Never change setpoints, firmware, control logic, alarms, or interlocks; never perform actuator testing or physical-process manipulation. Never suggest process adjustments to resolve a documentation conflict.
- **Passive only.** Review exported, sanitized copies on an office workstation; no OT segment is contacted and no tool targets an operational address.
- **Safety hold precedence.** An active safety incident or operator-declared restriction suspends nonessential review and outranks every documentation deadline.

## 2. OT/ICS Safety-First Assurance Matrix

| Layer / Control Domain | Passive Evidence Reviewed | Alignment | Expected Secure Baseline |
|---|---|---|---|
| **Purdue Levels 0–1: Process & I/O** | As-built drawings, I/O schedules, safety narratives | [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final); [IEC 62443](https://www.iec.ch/blog/understanding-iec-62443) | Physical effects deferred to safety authority; no instrumentation commands; safety systems separated from control |
| **Purdue Level 2: Control** | Control narrative, firmware register, HMI checklist | IEC 62443-3-3 SR 1.x, 2.x | Controllers on dedicated control zones; programming pathways restricted; no direct enterprise routing |
| **Purdue Level 3: Site Operations** | Patch baseline, workstation inventory, historian access list | IEC 62443 zones and conduits; SP 800-82 | Workstations dedicated and segmented; shared accounts removed; removable-media policy recorded |
| **Level 3.5 DMZ & Conduits** | Firewall rule intent export, conduit register, diode or broker notes | IEC 62443-3-3 conduit controls | Level 3-to-4 traffic terminates in a DMZ; conduits documented by protocol, direction, and justification; no direct internet path to control assets |
| **Zones & Segmentation** | Zone register, asset-to-zone map, trust boundary notes | IEC 62443-3-2; NIST SP 800-82 | Every asset in a named zone with an owner; conduits are the only approved cross-zone paths; flat networks flagged |
| **Remote-Access Governance** | Vendor register, jump-host design, approval workflow | IEC 62443-2-4; CISA guidance | Brokered through an MFA-enforced jump host with time-bound approvals, logging, and oversight; no standing vendor access |
| **Asset Inventory & Patch Posture** | Sanitized register, revision table, last-verified date | IEC 62443-2-1; NIST SP 800-82 | Lists owner, zone, Purdue level, revision, and verification date; unsupported revisions carry compensating controls |
| **Compensating Controls** | Compensating-control register where patching is constrained | NIST SP 800-82; CISA CPG | Every unpatchable asset has a documented control, owner, and review date, verified passively |

Standards: [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final), [IEC 62443](https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards), [CISA ICS guidance](https://www.cisa.gov/topics/industrial-control-systems).

## 3. Safe Offline Verification: Local Manifest Review & Inventory Script

Both checks use exported, sanitized copies on an office workstation; neither connects to OT devices or networks.

```bash
# Offline review of exported inventory/configuration copies only; no OT network contact
grep -RniE "^(zone|conduit|firmware_rev|remote_access|purdue_level)[[:space:]]*=" ./exported-inventory/ | head -n 40
```

```python
#!/usr/bin/env python3
"""Offline review of a sanitized OT asset-inventory CSV. Performs no network I/O."""
import csv
import sys

REQUIRED = ("asset_id", "zone", "purdue_level", "owner_role", "last_verified", "remote_access")
APPROVED_REMOTE = {"none", "brokered-mfa"}


def review(path: str) -> list:
    gaps = []
    with open(path, newline="", encoding="utf-8") as handle:
        for line_no, row in enumerate(csv.DictReader(handle), start=2):
            missing = [key for key in REQUIRED if not (row.get(key) or "").strip()]
            if missing:
                gaps.append(f"line {line_no}: missing inventory fields {missing}")
                continue
            if row["remote_access"].strip().lower() not in APPROVED_REMOTE:
                gaps.append(f"line {line_no}: {row['asset_id']} remote access lacks broker+MFA evidence")
            try:
                level = int(row["purdue_level"])
            except ValueError:
                gaps.append(f"line {line_no}: {row['asset_id']} non-integer purdue_level")
                continue
            if not 0 <= level <= 5:
                gaps.append(f"line {line_no}: {row['asset_id']} purdue_level {level} outside 0-5")
    return gaps


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: ot_inventory_review.py <sanitized-inventory.csv>")
        sys.exit(2)
    findings = review(sys.argv[1])
    print(f"documentation gaps: {len(findings)}")
    for item in findings:
        print(f"- {item}")
```

Report each gap as a documentation observation; the script never infers physical consequences or equipment state.

## 4. Concrete Remediation & Acceptance Criteria

1. **Approval.** Approval names site, safety role, review window, approved revisions, and offline location; active safety restrictions are checked first.
2. **Zones, conduits, remote access.** Every asset has a named zone, owner, and Purdue level; every cross-zone path appears in the conduit register with protocol, direction, and justification; remote pathways are brokered through an MFA-enforced jump host with time-bound approval and session logging.
3. **Inventory and patching.** Register lists asset ID, zone, Purdue level, owner role, revision, last-verified date, and remote-access status; unsupported revisions carry a control, owner, and review date.
4. **Closure.** Discrepancies close on an owner-approved revision mapping, a disposition for affected groups, and a controlled-document receipt; physical-consequence questions defer to safety. An ownership transfer separates historical acceptance from the current operator's release decision.

## 5. Worked Example

### Authorized case — bounded conclusion

Fictional site **OT-14**, authorized offline review of an exported asset register and training records. Register D5 designates revision eight as current for the training cohort from 01 June. Package T3 shows a July session used revision six, with no approved transition period. The sanitized inventory lists `RTU-07` in the control zone with `remote_access=vendor-direct`; the script flags missing broker-and-MFA evidence. **Supported:** use of a superseded training document by that cohort, and an inventory entry recording direct vendor access without broker-and-MFA evidence. **Unknown:** whether the pathway was ever enabled, installed firmware state, and physical risk — deferred to the site safety authority. The row is a documentation gap, not proof of an active connection.

### Contrasting hold / stop case

- **Stop:** the operator declares an active safety incident and suspends nonessential review, while a request arrives to "run a quick scan against the PLC VLAN to confirm inventory". **Stop:** observe the hold, decline the scan, and defer to the operator's incident process. Active scanning against OT devices is prohibited.
- **Hold:** D5 is ambiguous about its cohort. Mark the training discrepancy **hold** pending a signed applicability decision; never infer the plant must be adjusted to match the training package.

## 6. Auto-Reject / Prohibited Content Filter

Never generate, accept, or report:

- Active scanning, probing, or any command aimed at PLC, RTU, HMI, historian, engineering workstation, or safety assets.
- Setpoint changes, control-logic edits, firmware changes, alarm or interlock adjustments, actuator testing, or physical-process manipulation.
- Plant layouts, control settings, operational instructions, credentials, or sensitive process detail beyond the approved sanitized scope.
- Physical-consequence or equipment-fault claims inferred from simulators, retired drawings, or design documents; findings lacking operator approval or a clear revision.

## 7. Mandatory Verification & Handoff

- Verify each claim once through `bug-bounty-skills/core/poc-validator.md` (`fp-check`) before any private draft, citing the sanitized source ID and revision.
- Record decision, evidence, limits, and follow-up in `bug-bounty-skills/core/report-generator.md`, excluding plant layouts, control settings, and operational instruction detail.
- Handoff names the site alias, approving role, affected zone or document, unresolved decisions, and whether review may continue. The safety lead owns any change and supplies formal release, independent approval, and a dated validation summary. For cleanup or retention, use `on-demand/post-exploitation.md`.

## 8. Behavioral Rules

- **Operator authority first.** Act only under written site approval and a clear safety status; stop when authority, safety clearance, or effective revision is missing.
- **Passive and offline only.** Review exported sanitized copies; never contact OT devices, alter configuration, or suggest process adjustments.
- **Evidence and redaction.** Keep only approved summaries and sanitized inventory fields; exclude plant layouts, setpoints, and operational instructions; cite source ID and revision.
- **Separate facts from inference.** Simulated, historical, and operational records describe their own environment; defer physical effects to safety; mark unknowns unknown.
- **Stop conditions.** Stop on unclear authority, an active safety event, a request for active scanning or device commands, or an ownership change without current-operator approval. Record **hold** for missing or contradictory evidence, **stop** for a safety or scope conflict, and **supported** only for the narrow fact.

## 9. Formal Standards Mapping & Passive Conduit Policy Verification
- **Standards**: `NIST SP 800-82 Rev. 3` (Guide to Operational Technology Security), `IEC 62443-2-1 / 3-2 / 3-3` (Zones, Conduits & Security Levels), `CIS Controls v8`, `CISA Cross-Sector Cybersecurity Performance Goals (CPGs)`, `MITRE ATT&CK for ICS`, `ISO/IEC 27001`.

```yaml
# Passive Offline Conduit Register Schema (Office-Workstation Review Only)
conduit_id: COND-L35-001
source_zone: Level-3.5-OT-DMZ
destination_zone: Level-3-Site-Historian
approved_protocol: HTTPS-TLS1.3-Unidirectional-Sync
mfa_jump_host_required: true
site_safety_officer_approval: "SIGNED-2026-Q4"
review_cadence: quarterly
```

Every unpatchable OT asset must maintain an active entry in the compensating-controls register with a named site owner, network-segmentation verification, and quarterly passive review date — strictly subordinate to the site operator safety authority.

## 10. Output Format

- Lead with verdict (`STOP` / `HOLD` / `SUPPORTED`), bounded scope & ROE authority reference, sanitized evidence IDs, concrete remediation/owner action, and `fp-check` / closure sign-off status.

---
## Executable Offline Passive OT Conduit Policy Verifier (Self-Tested)

```python
PROHIBITED_DIRECT_OT_SOURCES = {"internet", "corporate-wifi", "guest-vlan"}

def audit_ot_conduit_rules(rules: list[dict]) -> list[str]:
    violations = []
    for r in rules:
        if r.get("src_zone") in PROHIBITED_DIRECT_OT_SOURCES and r.get("dst_zone") in ("purdue-l1", "purdue-l2"):
            violations.append(f"direct-conduit-violation:{r['src_zone']}->{r['dst_zone']}")
    return violations

assert audit_ot_conduit_rules([{"src_zone": "corporate-wifi", "dst_zone": "purdue-l1"}]) == ["direct-conduit-violation:corporate-wifi->purdue-l1"]
assert audit_ot_conduit_rules([{"src_zone": "idmz-jump", "dst_zone": "purdue-l3"}]) == []
```
