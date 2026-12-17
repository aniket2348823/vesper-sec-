---
name: social-engineering
description: "Authorized consent-based awareness-simulation governance and anti-phishing program review: HR/legal/privacy approval, cohort consent, fictional benign content, aggregate-only metrics, and report-triage assurance."
---

# Consent-Based Awareness Simulation & Anti-Phishing Governance

Use this skill ONLY to review the **governance, consent, and measurement design** of an organization's own awareness-simulation program and its anti-phishing reporting workflow. It reviews **plans, approvals, consent records, and sanitized aggregates**. It is **not** a live social-engineering playbook: nothing is sent, no page is hosted, no person is targeted, no credential or session value is collected.

## 1. Scope & Non-Destructive Guardrails

Authorized use requires a written engagement record naming the program owner, review window, participant population, and full approval chain: **program owner, HR, legal, and privacy** at minimum, plus works-council approval where employees are represented. A missing signature is a **stop**, never a caveat. The boundary is the approved cohort and reporting purpose; a department added mid-study, a second purpose, or a manager asking for per-person results needs a fresh written decision from the same approvers.

Forbidden regardless of stated justification:

- Contacting, profiling, ranking, or scoring any real employee, contractor, or third party.
- Producing message content, subject lines, pretext narratives, or impersonation material.
- Reviewing or hosting any page, form, or endpoint that accepts a password, one-time code, session token, or identity assertion.
- Using real breach data, internal documents, a person's name, or a brand likeness as material.
- Converting individual outcomes into performance, disciplinary, or access decisions.
- Publishing cohort sizes below the suppression threshold, or totals a reader can subtract back to one person.

Read-only means reading the plan, consent record, approvals, aggregate export, and mail-authentication and triage configuration. Produce a decision record; change nothing.

## 2. Governance Control Matrix

| Governance Domain | Read-Only Evidence | Expected Secure Baseline |
|---|---|---|
| **Authorization chain** | Signed approvals, engagement window, named population | Owner, HR, legal, privacy signed before cohort contact; window and population stated in days and headcount |
| **Informed consent** | Consent text, notice timing, opt-out path, non-participant record | Written opt-in or a disclosed policy clause with advance notice; opt-out needs no reason and carries no consequence |
| **Cohort scope** | Cohort definition, inclusion rules, suppression threshold | Fixed cohort for the period; at least 25 unique participants per reported cell |
| **Content safety** | Content class, review sign-off, approved theme list | Fictional and benign only: no urgency, fear, authority, or financial-loss framing; no real names, brands, or internal projects |
| **Credential handling** | Any form, landing page, or data field in the design | Zero collection fields; reject the design rather than "protect" the input |
| **Metrics** | Export schema, numerator and denominator definitions | Aggregate counts only; every rate states its denominator in words; no per-person rows |
| **Suppression** | Suppression rule, complementary-cell check, prior releases | Sub-threshold cells withheld, and the complement withheld too, so subtraction cannot re-identify anyone |
| **Report workflow** | Report-button coverage, triage queue, SLA, SPF/DKIM/DMARC, lookalike monitoring | One-click report in every client; triage SLA in hours; DMARC `p=reject` on primary domains; external-sender banner on |
| **Minimization** | Retained fields, retention schedule, deletion receipt | No message content, recipient lists, or person-bound timestamps; retention capped and evidenced |
| **Closure** | Closure memo, curriculum change request, participant debrief | Debrief offered to every participant; findings routed to training content, not to individuals |

## 3. Safe Offline Governance-Packet Validator

Run against the approved packet only. No network access, no messaging; it checks paperwork completeness before anyone is engaged.

```python
#!/usr/bin/env python3
"""Validate an awareness-simulation governance packet. Offline, read-only.
Exit 0 = acceptable, 1 = blocking gap, 2 = malformed input."""
import json
import pathlib
import re
import sys

APPROVALS = {"program_owner", "hr", "legal", "privacy"}
CONSENT = {"written-opt-in", "policy-clause-with-advance-notice"}
MIN_COHORT = 25
MAX_RETENTION_DAYS = 90
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]{2,}")
PHONE = re.compile(r"(?<!\d)(?:\+?\d[\s-]?){9,15}(?!\d)")


def gaps_in(packet):
    gaps = []
    signed = {a.get("role") for a in packet.get("approvals", []) if a.get("signed") is True}
    gaps += [f"missing signed approval: {r}" for r in sorted(APPROVALS - signed)]
    if packet.get("consent_basis") not in CONSENT:
        gaps.append("consent basis absent or unapproved")
    if int(packet.get("cohort_size", 0)) < MIN_COHORT:
        gaps.append(f"cohort below threshold {MIN_COHORT}")
    if packet.get("content_class") != "fictional-benign":
        gaps.append("content class is not fictional-benign")
    if packet.get("collects_credentials") is not False:
        gaps.append("design collects credentials")
    if packet.get("aggregate_only") is not True:
        gaps.append("output is not aggregate-only")
    if int(packet.get("retention_days", 9999)) > MAX_RETENTION_DAYS:
        gaps.append(f"retention exceeds {MAX_RETENTION_DAYS} days")
    return gaps


def main():
    if len(sys.argv) != 2:
        print("usage: validate_packet.py <packet.json>")
        return 2
    path = pathlib.Path(sys.argv[1])
    try:
        packet = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"malformed packet: {exc}")
        return 2
    gaps = gaps_in(packet)
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if EMAIL.search(line) or PHONE.search(line):
            gaps.append(f"personal identifier at line {line_no}")
    if gaps:
        print("BLOCKED - resolve before engaging any cohort:")
        for gap in gaps:
            print(f"  - {gap}")
        return 1
    print("ACCEPTABLE - packet complete; approved aggregate review only.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

## 4. Concrete Remediation & Acceptance Criteria

1. **Complete the approval chain.** Attach the missing signature with a date. *Acceptance:* validator exits `0` with all four roles signed.
2. **Remove any collection design.** A design that would record a typed secret becomes a benign prompt with zero fields. *Acceptance:* `collects_credentials` is `false` and no form element exists.
3. **Meet the threshold or suppress.** Merge periods at a common aggregation level, or withhold the cell and its complement. *Acceptance:* every published cell at or above 25 unique participants.
4. **Close the reporting loop.** Publish report-button coverage, median triage time, and DMARC enforcement. *Acceptance:* all three reported against the prior period; `p=reject` evidenced by a policy record.
5. **Delete study data.** Remove message content, recipient lists, and person-bound timestamps; retain aggregate counts only. *Acceptance:* deletion receipt filed before the closure memo circulates.

Basis: [NIST SP 800-50](https://csrc.nist.gov/pubs/sp/800/50/final) for awareness-program structure, [NIST SP 800-53 Rev. 5 AT-2](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) for simulated-event controls, and [CISA phishing guidance](https://www.cisa.gov/resources-tools/resources/phishing-guidance-stopping-attack-cycle-phase-one) for the defensive reporting workflow.

## 5. Worked Example

**AUTHORIZED — bounded conclusion.** An organization approves a benign awareness simulation for a fixed 40-person cohort with written opt-in, all four signatures, and aggregate-only reporting. The export shows 12 prompts and a median report time of 6 hours against a stated 4-hour SLA; three exceeded it. Conclusion: *the report-triage workflow missed its own target on 3 of 12 events in this cohort during this window.* Nothing follows about other departments, other quarters, individual reporters, or the cause of delay. Remediation: staffing review for the triage queue, then re-measure.

**HOLD / STOP — contrasting case.** The program asks that the next round include a named senior manager's display name and a lookalike sign-in panel to "test realism". **Stop.** Two independent failures: targeting a real person, and introducing a credential-collection surface. No approval makes that reviewable here. Safe next step: decline, keep the fictional-benign theme list, route the realism concern to the awareness-content owner.

A **hold** applies when a count is present but the denominator is ambiguous (invitations versus unique participants). Hold the rate, request a corrected aggregate, and do not ask for identifiable records to resolve it.

## 6. Auto-Reject / Prohibited Content Filter

Never report, and never generate:

- Any message body, subject line, pretext, or impersonation material.
- Any credential-collection surface, or advice on making one "safe".
- Named individuals, contact details, message content, or per-person rankings.
- Small-cell rates below threshold, or totals whose complement re-identifies a participant.
- Findings from unapproved cohorts, unapproved purposes, or unsigned approvals.
- Claims about individual susceptibility, intent, or competence.

Also reject as non-findings: cosmetic triage-tooling differences, and awareness-content opinions with no control or measurement behind them.

## 7. Mandatory Verification & Handoff

Confirm packet facts against the signed approvals and the custodian's aggregate export through `bug-bounty-skills/core/poc-validator.md` before drafting. Then record the bounded conclusion, suppression decisions, and remediation owner in `bug-bounty-skills/core/report-generator.md`. For unresolved cleanup of retained study records, use `bug-bounty-skills/on-demand/post-exploitation.md`.

## 8. Behavioral Rules

- **Scope:** approved cohort, purpose, and window. Anything else is a new decision.
- **Least impact:** read artifacts; never contact a participant, send, host, or collect.
- **Evidence discipline:** cite sanitized source IDs; state expected and observed values; label missing values unknown.
- **Redaction:** no names, contact data, message content, or person-bound timestamps. Aggregate counts only.
- **Stop conditions:** unclear authority, unsigned approval, real-person targeting, any collection field, sub-threshold cells, or a request to attribute results to an individual. State the reason and the safe next step, then stop.

## 9. Formal Standards Mapping & Anti-Phishing Governance Verification
- **Standards**: `NIST SP 800-50 Rev. 1` (Cybersecurity Awareness & Training Programs), `NIST SP 800-53` (`AT-2` Literacy Training & Awareness), `ISO/IEC 27001` (Annex A.6.3), `RFC 7489` (DMARC `p=reject` Organizational Anti-Spoofing Policy), `OWASP Logging Cheat Sheet` (Privacy & Minimization).

```bash
# Read-only defensive email-authentication baseline check for organizational anti-phishing posture
dig +short TXT _dmarc.example.com | grep -i "p=reject"
dig +short TXT example.com | grep -i "v=spf1"
```

```python
#!/usr/bin/env python3
"""Offline privacy-threshold suppression verifier for aggregate awareness reports."""
MIN_COHORT_CELL = 25
def check_suppression(cells: dict[str, int]) -> list[str]:
    return [name for name, n in cells.items() if n < MIN_COHORT_CELL]
print("Cells requiring suppression:", check_suppression({"engineering": 120, "finance": 18}))
```

Always enforce complementary-cell suppression alongside minimum cohort thresholds (`>= 25`) so published awareness metrics improve organizational training and report-button SLAs without ever enabling individual identification or punitive tracking.

## 10. Output Format

- Lead with verdict (`STOP` / `HOLD` / `SUPPORTED`), bounded scope & ROE authority reference, sanitized evidence IDs, concrete remediation/owner action, and `fp-check` / closure sign-off status.

---
## Executable Offline Cohort Privacy-Threshold & Consent Validator (Self-Tested)

```python
def validate_awareness_report(consent_signed: bool, cohort_size: int, min_threshold: int, contains_named_individuals: bool) -> list[str]:
    issues = []
    if not consent_signed:
        issues.append("missing-program-consent")
    if cohort_size < min_threshold:
        issues.append("cohort-below-anonymity-threshold")
    if contains_named_individuals:
        issues.append("individual-shaming-pii-prohibited")
    return issues

assert validate_awareness_report(True, 25, 10, False) == []
assert validate_awareness_report(True, 4, 10, True) == ["cohort-below-anonymity-threshold", "individual-shaming-pii-prohibited"]
```
