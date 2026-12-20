# Security Policy

## Authorized Use Only

**VesperSec** is built exclusively for **authorized application security testing, Vulnerability Reward Programs (VRPs), written bug-bounty engagements, and defensive posture assurance**.

- Never run active checks against any asset without explicit written scope and Rules of Engagement (ROE).
- Enforce the baseline `<= 4 req/sec` rate cap, owned test accounts (`TestAccountA` / `TestAccountB`), unique cache-busters, and post-finding artifact cleanup on every engagement.
- Tier 4 Hard-Boundary guides (`malware-dev`, `redteam-ops`, `social-engineering`, `wireless-hardware`, `scada-ics-ot`) are strictly offline defensive and governance references.

## Reporting a Vulnerability or Guardrail Regression

Please **do not** open a public issue for sensitive security defects in VesperSec's installer, agent permissions, or validator.

Report privately via **GitHub Security Advisories** (`Security` → `Report a vulnerability` on [`aniket2348823/vesper-sec-`](https://github.com/aniket2348823/vesper-sec-/security)) with:

1. Affected file path(s) and commit SHA
2. Description of the safety, permission, rate-limit, or installer issue
3. Minimal reproduction or suggested fix

## Automated Safety Enforcement

Every commit is validated by `node bug-bounty-skills/validate-bb.js` (`26` strict checks) covering least-privilege agent permissions (`edit`/`shell`/`.env` set to `ask`, `subagent` set to `deny`), Guardrails-first ordering, `<= 4 req/sec` rate-cap parity, zero weaponized/claiming/DoS patterns, TLS-verified PoC templates, `100%` NVD-linked CVEs, Python compilation, and live execution of all `46` offline fixtures.
