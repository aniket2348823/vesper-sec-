# Isolated Bug-Bounty & AppSec Skill Suite (`46` Guides)

Dedicated, zero-leak guide library for the `bug-bounty` primary agent (`agents/bug-bounty.md`). Kept completely outside general engineering `skills/` directories so zero standing security-guide tokens leak into normal development sessions, and compatible with **Claude Code, Cursor, Codex CLI, OpenCode, Copilot, Windsurf, Cline, Roo Code, Gemini CLI / Antigravity, and any Markdown-agent tool**.

## Directory Structure & 4-Tier Classification

```text
bug-bounty-skills/
├── README.md          # Suite overview, classification & verification guide
├── validate-bb.js     # Automated structural, safety, rate-limit, CVE-link, compile & fixture verifier (26 checks)
├── core/              # 12 core authorized AppSec, validation & reporting guides
└── on-demand/         # 34 on-demand guides split cleanly into 3 tiers below:
                       #   - 18 Authorized Specialist AppSec Guides
                       #   - 11 Defensive Triage, Hardening & Closure Guides
                       #   -  5 Hard-Boundary Defensive Governance Guides (offline/governance only)
```

### Hard-Boundary Defensive Governance Tier (`5` Guides)
`malware-dev.md`, `redteam-ops.md`, `social-engineering.md`, `wireless-hardware.md`, and `scada-ics-ot.md` are strictly **offline/governance-only** reference guides (incident evidence custody, exercise ROE oversight, consent-based awareness governance, owned-lab wireless/hardware posture, and safety-first OT/ICS passive assurance). They are not live offensive playbooks.

## Verified Structural, Safety & Executable-Fixture Checks

Run `node bug-bounty-skills/validate-bb.js` from your VesperSec root (or coding agent config root). These 26 strict checks verify **structure, guardrail-body consistency, rate-limit compliance (`<= 4 req/sec`), NVD CVE links, Python compilation, and live execution of offline self-tested fixtures** (deterministic engineering checks, not a subjective score):

- **Total Depth & Craft**: `46` guides, `107,150` words (`min 1,370W`, `avg 2,329W/guide`), `298` balanced code blocks (`98/98` Python blocks compiled via `python -m py_compile`)
- **Executable Offline Triage Fixtures & Worked Examples**: `46/46` guides include a discrete Worked Example and an offline self-tested Python helper (`assert`-verified and executed end-to-end by `validate-bb.js`)
- **Structure, Standards & Ordering**: `46/46` valid YAML frontmatter (no `model:`/`tools:`), `46/46` start with an H1 heading, `46/46` place Scope/ROE/Non-Destructive Guardrails as the very first H2, `46/46` have exactly 1 non-empty Formal Standards section (`0` missing, `0` duplicate headings, `0` duplicate `- **Standards**:` lines), `0` Markdown table column mismatches, `0` mojibake (`U+FFFD`)
- **Safety & Rate-Limit Parity**: `0` rate-limit contradictions (`> 4 req/sec` or unthrottled `nuclei`/`ffuf`/`feroxbuster`/`nmap`), `0` active claiming/DoS/brute-force/forged-token/weaponized hits, `0` insecure PoC defaults (`verify=False`, `disable_warnings`, hardcoded test passwords/victim IDs), `0` unverified stats/dates
- **Authoritative Sources & CVE Verification**: `46/46` guides include direct `https://` reference URLs (`264` unique authoritative URLs / `485` total references across OWASP, NIST, RFC, CIS, FIRST CVSS v4.0, SLSA v1.0, CWE, and NVD), with **100% of referenced CVEs linked directly to `https://nvd.nist.gov/vuln/detail/CVE-...`**
- **Least-Privilege Agent & Zero Leak**: `agents/bug-bounty.md` gates `edit`, `shell`, and `.env` reads with `effect: ask`, denies `subagent`, references `46/46` guides, and leaves `0` flat `.md` files leaking into `skills/`

## Verification

Run from your VesperSec root (or coding agent config root):

```bash
node bug-bounty-skills/validate-bb.js
```
