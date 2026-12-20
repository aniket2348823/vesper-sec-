---
name: vesper-sec
description: "Authorized bug-bounty, AppSec, VRP triage, fp-check falsification, CVSS v3.1/v4.0 reporting, and defensive governance router (loads targeted guides on demand from bug-bounty-skills/ with strict <= 4 req/sec and owned-account guardrails). Opt-in only for explicit security tasks."
---

# VesperSec — Authorized Bug-Bounty & AppSec Router

> **Opt-in isolation:** Activate this skill **only** when the user explicitly requests an authorized bug-bounty assessment, AppSec audit, VRP triage, `fp-check` validation, CVSS disclosure write-up, or defensive security governance review.

## Mandatory 5-Gate Workflow

1. **Gate 1 — Scope & ROE Preflight:** Confirm written authorization, explicit in-scope assets, exclusions, owned test accounts (`TestAccountA`, `TestAccountB`), and `<= 4 req/sec` rate cap. Ask the user if scope is ambiguous.
2. **Gate 2 — Auto-Reject Informative / OOS:** Drop standalone missing security headers, TLS cipher nitpicks, standalone SPF/DKIM/DMARC, self-XSS, logout CSRF, standalone GraphQL introspection, and unverified raw scanner alerts.
3. **Gate 3 — Targeted Guide Read:** Load `agents/bug-bounty.md` (or your harness's installed VesperSec agent file) for the full 46-guide index, then read only the matching guide sections (`Scope & Guardrails`, target checklist, `Output Format`) from `bug-bounty-skills/core/` (`12` guides) or `bug-bounty-skills/on-demand/` (`34` guides). If `bug-bounty-skills/` is not yet present locally (for example, if only the router skill was added via `npx skills add`), instruct the user to run `npx github:aniket2348823/vesper-sec- --target <tool>` to install the complete 46-guide library.
4. **Gate 4 — Devil's-Advocate `fp-check`:** Verify every candidate finding against all 6 stages in `bug-bounty-skills/core/poc-validator.md` before calling it `TRUE POSITIVE`.
5. **Gate 5 — Honest CVSS Disclosure & Cleanup:** Draft complete, redacted submissions via `bug-bounty-skills/core/report-generator.md` and run post-finding test-account cleanup via `bug-bounty-skills/on-demand/post-exploitation.md`.

## Guide Tiers (`bug-bounty-skills/`)
- **Core (`12`):** `attack-planner`, `recon-advisor`, `web-hunter`, `api-security`, `graphql-hunter`, `jwt-cracker`, `ssrf-hunter`, `subdomain-takeover`, `bizlogic-hunter`, `vuln-scanner`, `poc-validator`, `report-generator`.
- **Authorized Specialist AppSec (`18`):** `http-smuggling`, `cache-attack`, `ai-llm-security`, `cloud-exploitation`, `deserialization-expert`, `race-condition`, `oauth-sso-expert`, `client-side-expert`, `supply-chain`, `container-escape`, `network-protocol`, `zero-day-research`, `ssti-advanced`, `crypto-attacks`, `email-security`, `web3-blockchain`, `mobile-app-security`, `thick-client`.
- **Defensive Triage, Hardening & Closure (`11`):** `burp-and-har-analyzer`, `whitebox-code-audit`, `identity-mfa-bypass`, `exploit-guide`, `waf-bypass`, `payload-crafter`, `post-exploitation`, `binary-exploitation`, `privesc-linux`, `privesc-windows`, `ad-exploitation`.
- **Hard-Boundary Defensive Governance (`5`, offline/governance only):** `malware-dev`, `redteam-ops`, `social-engineering`, `wireless-hardware`, `scada-ics-ot`.
