# Isolated Bug-Bounty & AppSec Skill Suite (`46` Guides)

Dedicated, zero-leak guide library for the `bug-bounty` primary agent (`agents/bug-bounty.md`). Kept completely outside the engineering team's `skills/` directory so zero standing tokens leak into engineering sessions, and excluded locally via `.git/info/exclude` so private security guides are never pushed to the public engineering repository.

## Directory Structure & 4-Tier Classification

```text
bug-bounty-skills/
├── README.md          # Suite overview, classification & verification guide
├── validate-bb.js     # Automated structural, safety, compile & fixture-execution verifier (20 checks)
├── core/              # 12 core authorized AppSec, validation & reporting guides
└── on-demand/         # 34 on-demand guides split cleanly into 3 tiers below:
                       #   - 18 Authorized Specialist AppSec Guides
                       #   - 11 Defensive Triage, Hardening & Closure Guides
                       #   -  5 Hard-Boundary Defensive Governance Guides (offline/governance only)
```

### Hard-Boundary Defensive Governance Tier (`5` Guides)
`malware-dev.md`, `redteam-ops.md`, `social-engineering.md`, `wireless-hardware.md`, and `scada-ics-ot.md` are strictly **offline/governance-only** reference guides (incident evidence custody, exercise ROE oversight, consent-based awareness governance, owned-lab wireless/hardware posture, and safety-first OT/ICS passive assurance). They are not live offensive playbooks.

## Verified Structural, Safety & Executable-Fixture Checks

Run `node bug-bounty-skills/validate-bb.js` from your OpenCode config root. These 20 checks verify **structure, safety invariants, Python compilation, and live execution of offline self-tested fixtures** (deterministic engineering checks, not a subjective score):

- **Total Depth & Craft**: `46` guides, `106,883` words (`min 1,378W`, `avg 2,324W/guide`), `309` balanced code blocks (`97/97` Python blocks compiled via `python -m py_compile`)
- **Executable Offline Triage Fixtures & Worked Examples**: `46/46` guides include a discrete Worked Example and an offline self-tested Python helper (`assert`-verified and executed end-to-end by `validate-bb.js`)
- **Structure & Ordering**: `46/46` valid YAML frontmatter (no `model:`/`tools:`), `46/46` start with an H1 heading, `46/46` place Scope/ROE/Non-Destructive Guardrails as the very first H2, `0` duplicate `- **Standards**:` blocks, `0` Markdown table column mismatches, `0` mojibake (`U+FFFD`)
- **Authoritative Sources**: `46/46` guides include direct `https://` reference URLs (`266` verified standard/vendor links across OWASP, NIST, RFC, CIS, FIRST CVSS v4.0, SLSA v1.0, CWE/NVD)
- **Least-Privilege Agent & Zero Leak**: `agents/bug-bounty.md` gates `edit`, `shell`, and `.env` reads with `effect: ask`, denies `subagent`, references `46/46` guides, and leaves `0` flat `.md` files leaking into `skills/`

## Verification

Run from your OpenCode config root:

```bash
node bug-bounty-skills/validate-bb.js
```
