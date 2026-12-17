---
name: wireless-hardware
description: "Authorized wireless and hardware posture assurance: owned-equipment inventory, controlled-lab RF boundaries, WPA3/802.1X and Bluetooth/NFC/USB control review, firmware lifecycle and secure boot, custody, and redacted evidence."
---

# Authorized Wireless & Hardware Security Posture Assurance

Use this skill ONLY for **defensive posture review of owned or explicitly authorized wireless and hardware assets** — inventory reconciliation, configuration baseline checks, firmware lifecycle review, and custody evidence inside a documented authorization. Everything is local, read-only, and non-transmitting; this is **not** a live offensive playbook.

## 1. Scope & Non-Destructive Guardrails

Authorization must name the equipment, site, review window, and approving owner. Radio-adjacent work must also name the **controlled boundary**: an owned lab, shielded enclosure, or isolated range with no live production or third-party coverage, confirmed in writing by the spectrum coordinator. An unnamed device, room, or neighbour is a **stop**.

Regulatory and safety limits sit above technical ones. Band, power, and duty-cycle limits apply as written — in the United States, [47 CFR Part 15](https://www.ecfr.gov/current/title-47/chapter-I/subchapter-A/part-15) — and local spectrum authority rules elsewhere. Physical work follows site electrical-safety and lockout procedures; battery, enclosure, and antenna work belongs to the owner or a qualified technician.

Forbidden regardless of stated intent:

- Radio interference or degradation of a live wireless service.
- Emulating an unauthorized access point or impersonating a network.
- Intercepting, decoding, or retaining traffic, handshakes, identifiers, or credentials.
- Installing, modifying, or concealing hardware on any device, cable, or port.
- Operating radio equipment outside the approved band, power, or boundary.
- Capturing bystander devices or third-party identifiers.

Local inventory queries, local configuration exports, vendor attestations, and custody paperwork only. Change nothing; transmit nothing.

## 2. Defensive Posture Matrix

| Control Domain | Read-Only Evidence | Expected Secure Baseline |
|---|---|---|
| **Authorization & RF boundary** | Engagement record, site plan, named assets, spectrum confirmation | Every asset and room named; boundary documented; no live or third-party coverage |
| **Regulatory & safety** | Band, power, duty cycle, safety sign-off | Inside licensed/unlicensed limits; safety briefing recorded |
| **Inventory identity** | Asset register, model, serial, location, owner, successor links | One record per physical unit; signed successor links; no shared labels |
| **WPA3 / 802.1X** | Access-point config, RADIUS policy, PMF setting | WPA3-Enterprise or WPA2-Enterprise with 802.1X; PMF required; no shared PSK |
| **Segmentation** | SSID-to-VLAN map, firewall policy, client isolation | Corporate, guest, and IoT separated; guest isolated; IoT denied lateral paths |
| **Bluetooth / NFC** | Adapter state, pairing policy, discoverability, NFC enablement | Radios off when unused; pairing allowlisted; NFC off outside a stated use case |
| **USB & removable media** | Mass-storage service state, device-control policy, port authorization | Mass storage blocked; allowlisted devices only; ports secured where required |
| **Firmware & secure boot** | Installed revision, vendor support, signature state, secure boot | Supported firmware only; signed images; secure boot enforced; update path scheduled |
| **Chain of custody** | Intake receipt, custody interval, maintenance tickets, return receipt | Every state change attested by a named role; gaps recorded, not inferred |
| **Redaction & disposal** | Exported reports, config dumps, disposal receipt | No MAC addresses, serials, or location traces; disposition evidenced separately |

## 3. Safe Local Inventory & Offline Reconciliation

Local queries only; nothing here scans, transmits, or writes configuration.

```powershell
<# Read-only local posture inventory; no radio transmission, no scanning, no changes. #>
Get-CimInstance Win32_BIOS | Select-Object SerialNumber, SMBIOSBIOSVersion, ReleaseDate
Get-PnpDevice -Class Bluetooth -Status OK | Select-Object FriendlyName, InstanceId
Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, MacAddress
Confirm-SecureBootUEFI
Get-CimInstance Win32_PnPSignedDriver | Where-Object DeviceClass -in 'Bluetooth','Net' |
  Select-Object DeviceName, DriverVersion, IsSigned
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' -Name Start -ErrorAction SilentlyContinue
Get-NetFirewallProfile | Select-Object Name, Enabled
```

Reconcile the exported inventory offline against the authorization record:

```python
#!/usr/bin/env python3
"""Reconcile an authorized inventory export offline. Exit 0 = consistent, 1 = gap, 2 = malformed."""
import json
import pathlib
import sys

REQUIRED = ("asset_alias", "owner", "firmware_class", "custody_start", "authorized")
SUPPORTED_FIRMWARE = {"F-2024.1", "F-2025.1", "F-2025.2"}
MAX_CUSTODY_DAYS = 30


def reconcile(units):
    gaps = []
    for unit in units:
        alias = unit.get("asset_alias", "<unnamed>")
        gaps += [f"{alias}: missing {f}" for f in REQUIRED if not unit.get(f)]
        if unit.get("authorized") is not True:
            gaps.append(f"{alias}: not covered by the engagement record")
        if unit.get("firmware_class") not in SUPPORTED_FIRMWARE:
            gaps.append(f"{alias}: unsupported or unverified firmware")
        if unit.get("secure_boot") is not True:
            gaps.append(f"{alias}: secure boot not attested")
        if unit.get("custody_days", 0) > MAX_CUSTODY_DAYS:
            gaps.append(f"{alias}: custody interval exceeds the approved window")
        if unit.get("replaced_by") and not unit.get("replacement_amendment"):
            gaps.append(f"{alias}: replacement lacks a signed amendment")
    return gaps


def main():
    if len(sys.argv) != 2:
        print("usage: reconcile_inventory.py <inventory.json>")
        return 2
    try:
        data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
        units = data["units"]
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
        print(f"malformed inventory: {exc}")
        return 2
    gaps = reconcile(units)
    if gaps:
        print("BLOCKED - resolve before drawing any conclusion:")
        for gap in gaps:
            print(f"  - {gap}")
        return 1
    print(f"CONSISTENT - {len(units)} authorized unit(s) reconciled.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

## 4. Concrete Remediation & Acceptance Criteria

1. **WPA3-Enterprise on corporate SSIDs.** Enable 802.1X with per-user credentials and require Protected Management Frames. *Acceptance:* export shows enterprise mode, PMF required, no shared key.
2. **Segment guest and IoT.** Map each SSID to one VLAN and deny guest/IoT paths to internal ranges. *Acceptance:* firewall review shows the denial and guest isolation.
3. **Disable unused radios and ports.** Turn off Bluetooth and NFC without an approved use case; block mass storage. *Acceptance:* adapter state and device-control policy show the control.
4. **Close the firmware gap.** Move every unit to a supported, signed class and enforce secure boot. *Acceptance:* reconciliation exits `0` with a vendor attestation per unit.
5. **Repair custody records.** Attach a signed amendment per replacement and record the interval per unit. *Acceptance:* no inherited label without a signed successor link.
6. **Redact before circulation.** Strip MAC addresses, serials, and location traces. *Acceptance:* the evidence set reports zero identifiers.

Basis: [NIST SP 800-153](https://csrc.nist.gov/pubs/sp/800/153/final) for wireless LAN configuration, [NIST SP 800-193](https://csrc.nist.gov/pubs/sp/800/193/final) for firmware resiliency, and [NIST SP 800-147](https://csrc.nist.gov/pubs/sp/800/147/final) for BIOS integrity.

## 5. Worked Example

**AUTHORIZED — bounded conclusion.** An owner authorizes a one-week review of training unit A in a controlled lab, with a signed custody receipt and firmware class F-2025.1. Collection shows secure boot enforced, Bluetooth enabled with no approved use case, and mass storage permitted. Conclusion: *on unit A, during the stated window, two baseline controls were not enforced: the Bluetooth radio was enabled without a documented use case, and removable media permitted mass storage.* The claim does not extend to the fleet, other rooms, or other firmware classes.

**HOLD — missing attestation.** Unit B appears under the same training-room label with no amendment after a hardware exchange. **Hold.** The record cannot establish which physical device was observed, so no claim is supportable. Safe next step: request the signed amendment and a per-unit attestation; retain the unit A conclusion only.

**STOP — boundary breach.** A request asks to observe client behaviour by standing up a test network in a shared office and capturing what nearby devices send. **Stop.** Outside the controlled boundary, involving third-party devices, requiring interception. Decline; offer a lab-isolated configuration review of the owned access point's exported settings instead.

## 6. Auto-Reject / Prohibited Content Filter

Never report, and never generate:

- Radio interference or transmission-disruption procedures.
- Unauthorized access-point emulation, network impersonation, or client-capture setups.
- Traffic, handshake, identifier, or credential interception and any decoding guidance.
- Covert hardware modification or physical-bypass instructions.
- Findings from unnamed devices, bystander equipment, or out-of-window custody.
- Unredacted MAC addresses, serials, or location traces.
- Fleet-wide conclusions drawn from one unit or a mismatched firmware class.

## 7. Mandatory Verification & Handoff

Confirm each posture claim against the per-unit attestation and signed authorization through `bug-bounty-skills/core/poc-validator.md` before drafting. Then record affected asset aliases, the bounded conclusion, and the exact baseline diff in `bug-bounty-skills/core/report-generator.md`. For custody return and retained-record disposal, use `bug-bounty-skills/on-demand/post-exploitation.md`.

## 8. Behavioral Rules

- **Scope:** named assets, site, window, and documented boundary. Unnamed means out of scope.
- **Least impact:** local reads and paperwork only; no transmission, no configuration change, no physical touch beyond the owner's own work.
- **Evidence discipline:** one record per unit; state expected and observed values; label missing attestations unknown.
- **Redaction:** no MAC addresses, serials, location traces, or third-party identifiers in shared artifacts.
- **Stop conditions:** unclear authority, uncontrolled RF boundary, bystander devices, interception request, unsigned replacement, or unsupported firmware. State the reason and safe next step, then stop.

## 9. Formal Standards Mapping & Offline Config Baseline Verification
- **Standards**: `NIST SP 800-153` (Guidelines for Securing Wireless Local Area Networks), `NIST SP 800-193` (Platform Firmware Resiliency), `CIS Benchmarks` (Network & Endpoint Hardening), `IEEE 802.11` (WPA3-Enterprise / 802.1X / PMF), `47 CFR Part 15`, `ISO/IEC 27001`.

```python
#!/usr/bin/env python3
"""Offline check of exported AP/wireless JSON baseline for WPA3/802.1X/PMF compliance."""
import json, pathlib

aps = json.loads(pathlib.Path("exported-ap-config.json").read_text(encoding="utf-8"))
non_compliant = [
    ap["alias"] for ap in aps
    if ap.get("auth") not in ("WPA3-Enterprise", "WPA2-Enterprise-802.1X") or not ap.get("pmf_required")
]
print("Non-compliant wireless profiles:", non_compliant)
```

Verify signed firmware currency, secure-boot enforcement, guest-to-corporate VLAN isolation, and complete chain-of-custody redaction (zero raw MAC addresses or serial numbers in reports) before signing off any owned-equipment posture review.

## 10. Output Format

- Lead with verdict (`STOP` / `HOLD` / `SUPPORTED`), bounded scope & ROE authority reference, sanitized evidence IDs, concrete remediation/owner action, and `fp-check` / closure sign-off status.

---
## Executable Offline Wireless Config Baseline Posture Auditor (Self-Tested)

```python
def audit_wlan_profile(profile: dict) -> list[str]:
    issues = []
    if profile.get("security") not in ("WPA3-Enterprise", "WPA3-Personal", "WPA2-Enterprise-802.1X"):
        issues.append(f"weak-wlan-security:{profile.get('security')}")
    if profile.get("wps_enabled", False):
        issues.append("wps-must-be-disabled")
    if not profile.get("pmf_required", False):
        issues.append("pmf-80211w-not-enforced")
    return issues

assert audit_wlan_profile({"security": "WPA3-Enterprise", "wps_enabled": False, "pmf_required": True}) == []
assert audit_wlan_profile({"security": "WEP", "wps_enabled": True, "pmf_required": False}) == [
    "weak-wlan-security:WEP", "wps-must-be-disabled", "pmf-80211w-not-enforced"
]
```
