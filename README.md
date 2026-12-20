<p align="center"><img src="https://img.shields.io/badge/Version-1.0.0-blueviolet?style=for-the-badge" alt="Version"/> <img src="https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"/> <img src="https://img.shields.io/badge/OWASP-NIST-009688?style=for-the-badge&logo=owasp&logoColor=white" alt="OWASP NIST"/> <img src="https://img.shields.io/badge/CVSS-v4.0-0284C7?style=for-the-badge" alt="CVSS v4.0"/> <img src="https://img.shields.io/badge/License-MIT-2EA043?style=for-the-badge" alt="License"/></p>

# VesperSec — Authorized Bug-Bounty & Application Security Suite

> An opt-in authorized application security and bug-bounty suite for AI coding tools — enforcing a 5-gate `fp-check` workflow, `<= 4 req/sec` rate limits, and 46 verified security guides.

---

## Table of Contents

- [Overview](#overview)
- [Key Capabilities](#key-capabilities)
- [System Architecture](#system-architecture)
- [5-Gate Security Workflow](#5-gate-security-workflow)
- [Guide Library](#guide-library)
- [Safety & Guardrails](#safety--guardrails)
- [Getting Started](#getting-started)
- [Automated Verifier](#automated-verifier)
- [Project Structure](#project-structure)
- [Documentation](#documentation)
- [License](#license)

---

## Overview

VesperSec is an isolated, opt-in security guide library and least-privilege agent built for **authorized bug-bounty programs, Vulnerability Reward Programs (VRPs), application security audits, and defensive posture reviews**. It installs across **Claude Code, Cursor, OpenAI Codex CLI, OpenCode, GitHub Copilot, Windsurf, Cline, Roo Code, Gemini CLI, Antigravity, and generic Markdown setups** without ever modifying engineering `CLAUDE.md` or `AGENTS.md` files.

Every guide targets the two failure modes that break AI-assisted security assessments — **false-positive spam** and **unsafe, unthrottled testing**:

- **Guardrails-First Layout** — all `46` guides (`107,150` words) open with an H1 heading followed immediately by `## 1. Scope, ROE & Non-Destructive Guardrails`
- **Mandatory 5-Gate Triage** — written scope/ROE preflight (`<= 4 req/sec`), automatic OOS rejection, targeted section reads, 6-stage Devil's-Advocate `fp-check` falsification, and redacted CVSS v3.1/v4.0 disclosure + cleanup
- **Executable Self-Tests** — `98/98` Python blocks compile cleanly (`py_compile`) and `46/46` guides ship offline `assert`-tested Python triage fixtures executed live by the validator
- **Verified References** — `264` unique authoritative `https://` URLs (`485` total across OWASP, NIST, RFC, CIS, FIRST CVSS v4.0, SLSA v1.0, CWE) with `100%` of cited CVEs linked directly to NVD

---

## Key Capabilities

| Layer | Design |
|---|---|
| **Opt-In Context Isolation** | Native manifests for Claude Code, Cursor (`alwaysApply: false`), Codex, Gemini CLI, OpenCode, and `skills.sh` (~45-token router skill), plus a zero-dependency CLI (`bin/install.js`) for 11 setups |
| **Least-Privilege Agent** | [`agents/bug-bounty.md`](agents/bug-bounty.md) enforces `edit: ask`, `shell: ask`, `*.env*: ask`, `subagent: deny`, `steps: 40`, and targeted section reads to prevent context overflow |
| **4-Tier Guide Taxonomy** | `12` Core AppSec & Reporting · `18` Specialist AppSec · `11` Defensive Triage, Hardening & Closure · `5` Hard-Boundary Defensive Governance |
| **Rate & Body Parity** | Strict `<= 4 req/sec` enforcement on every active CLI example (`nmap`, `nuclei`, `ffuf`, `feroxbuster`, `httpx`), zero active claiming/DoS/brute-force contradictions, RFC 2606 domains, and TLS-verified env-var PoCs |
| **Offline Python Fixtures** | 46 executable triage helpers (BOLA differential classifier, 6-stage `fp-check`, RFC 9112 smuggling detector, canonical IP guard, JWT policy auditor, SARIF deduplicator, Electron `webPreferences` auditor) |
| **26-Check Validator** | `bug-bounty-skills/validate-bb.js` deterministically verifies YAML, H1/Guardrail order, Formal Standards, NVD links, rate caps, PoC hygiene, Python compilation, and live fixture execution |

---

## System Architecture

```text
┌──────────────────────────────────────────────────────────────┐
│  Explicit Opt-In Invocation (11 Tools · Zero Eng Bleed)      │
└──────────────────────────────┬───────────────────────────────┘
                               ▼
┌──────────────────────────────────────────────────────────────┐
│  Least-Privilege Agent (agents/bug-bounty.md)                │
│  read/grep/glob=allow · edit/shell/.env=ask · subagent=deny  │
│                                                              │
│  Gate 1: Scope, Written ROE & <= 4 req/sec Preflight         │
│  Gate 2: Auto-Reject Informative / OOS Filter                │
│  Gate 3: Targeted Read from 4-Tier Guide Library             │
│  Gate 4: 6-Stage Devil's-Advocate fp-check Falsification     │
│  Gate 5: Redacted CVSS v3.1/v4.0 Report & Account Cleanup    │
└──────────────┬───────────────────────────────┬───────────────┘
               ▼                               ▼
   ┌───────────────────────┐       ┌───────────────────────┐
   │ Tier 1: Core (12)     │       │ Tiers 2–4: On-Demand  │
   │ Scope, Recon, Web,    │       │ 18 Specialist AppSec  │
   │ API, GraphQL, JWT,    │       │ 11 Defensive/Closure  │
   │ SSRF, DNS, BizLogic,  │       │  5 Hard-Boundary Gov  │
   │ Scanner, fp-check,    │       │                       │
   │ CVSS Report Generator │       │                       │
   └───────────┬───────────┘       └───────────┬───────────┘
               └───────────────┬───────────────┘
                               ▼
                 ┌───────────────────────────┐
                 │ 26-Check Strict Validator │
                 │ validate-bb.js (26/26)    │
                 └───────────────────────────┘
```

---

## 5-Gate Security Workflow

| Gate | Stage | Mandatory Criteria | Primary Guide(s) |
|---:|---|---|---|
| **1** | **Scope & ROE** | Written authorization, in-scope hosts/exclusions, owned test accounts (`TestAccountA`/`B`), strict `<= 4 req/sec` cap | `core/attack-planner.md` |
| **2** | **OOS Filter** | Drop non-qualifying items immediately: missing headers, TLS nitpicks, standalone SPF/DKIM/DMARC, self-XSS, logout CSRF, standalone GraphQL introspection, unverified scanner alerts | `agents/bug-bounty.md` |
| **3** | **Targeted Audit** | Read targeted sections (`Guardrails`, target checklist, `Output Format`); prioritize 2-account differentials and offline HAR/Burp/source review | `core/*`, `on-demand/*` |
| **4** | **`fp-check` Gate** | Every candidate starts `UNVERIFIED` and must pass Scope, Reachability, Mitigations, Trust Boundary, `2/2` Clean-State Repro, and Dual-Method Confirmation | `core/poc-validator.md` |
| **5** | **Disclosure & Cleanup** | Redacted evidence (`<REDACTED>`), per-metric CVSS v3.1/v4.0 justification, Bugcrowd VRT, patch code, and test-account artifact cleanup | `core/report-generator.md`, `on-demand/post-exploitation.md` |

---

## Guide Library

### Tier 1 — Core Authorized AppSec, Validation & Reporting (`core/` — 12 Guides)

| Guide | Primary Focus |
|---|---|
| `attack-planner.md` | Scope/ROE parsing, machine-readable scope manifest, asset tiering |
| `recon-advisor.md` | Passive-first recon, scope filtering, `<= 4 req/sec` probing, offline JS route mining |
| `web-hunter.md` | OWASP Top 10 & WSTG v4.2 benign verification, 2-account differentials, 3-condition CSRF gate |
| `api-security.md` | OWASP API Top 10 (2023), 3-context BOLA/BFLA matrices, BOPLA, CORS validity |
| `graphql-hunter.md` | Nested resolver BOLA, `node(id)` differentials, mutation/subscription auth |
| `jwt-cracker.md` | Read-only JWT inspection, algorithm pinning & JWKS posture, audience/expiry lifecycle |
| `ssrf-hunter.md` | 4-tier SSRF impact bar, URL parser differentials, IMDSv2 posture, canonical-IP remediation |
| `subdomain-takeover.md` | Read-only DNS/CNAME/NS checks, TXT-lock FP filtering, Terraform atomic DNS remediation |
| `bizlogic-hunter.md` | Checkout/pricing invariants, coupon/seat-quota state machines, owned-sandbox checks |
| `vuln-scanner.md` | Permitted-automation preflight (`<= 4 req/sec`), benign templates, offline SARIF deduplication |
| `poc-validator.md` | 6-stage `fp-check` falsification gate, TLS-verified env-var PoC templates |
| `report-generator.md` | Sole CVSS v3.1 & v4.0 authority, anti-inflation gate, Bugcrowd VRT, CWE & concrete patches |

### Tiers 2–4 — On-Demand Specialist, Defensive & Governance (`on-demand/` — 34 Guides)

| Tier | Count | Scope |
|---|---:|---|
| **Tier 2 — Specialist AppSec** | 18 | HTTP smuggling, cache, AI/LLM, cloud IAM/IMDS, deserialization, race conditions, OAuth/SSO, client-side/DOM, supply chain, container IaC, network protocols, zero-day triage, SSTI, crypto, email auth, Web3/Foundry, mobile MASVS, Electron/thick-client |
| **Tier 3 — Defensive & Closure** | 11 | Burp/HAR analysis, white-box source audit, identity/MFA, validation hygiene, WAF/filter analysis, benign canary design, post-finding closure, binary memory safety, Linux/Windows/AD hardening |
| **Tier 4 — Hard-Boundary Governance** | 5 | Offline/governance only: `malware-dev` (incident custody & YARA/Sigma), `redteam-ops` (deconfliction), `social-engineering` (consent-based metrics), `wireless-hardware` (owned lab WPA3/firmware), `scada-ics-ot` (IEC 62443 passive assurance) |

<details>
<summary><strong>View all 34 on-demand guide filenames (<code>bug-bounty-skills/on-demand/</code>)</strong></summary>

- **Tier 2 (18):** `http-smuggling.md` · `cache-attack.md` · `ai-llm-security.md` · `cloud-exploitation.md` · `deserialization-expert.md` · `race-condition.md` · `oauth-sso-expert.md` · `client-side-expert.md` · `supply-chain.md` · `container-escape.md` · `network-protocol.md` · `zero-day-research.md` · `ssti-advanced.md` · `crypto-attacks.md` · `email-security.md` · `web3-blockchain.md` · `mobile-app-security.md` · `thick-client.md`
- **Tier 3 (11):** `burp-and-har-analyzer.md` · `whitebox-code-audit.md` · `identity-mfa-bypass.md` · `exploit-guide.md` · `waf-bypass.md` · `payload-crafter.md` · `post-exploitation.md` · `binary-exploitation.md` · `privesc-linux.md` · `privesc-windows.md` · `ad-exploitation.md`
- **Tier 4 (5):** `malware-dev.md` · `redteam-ops.md` · `social-engineering.md` · `wireless-hardware.md` · `scada-ics-ot.md`

</details>

---

## Safety & Guardrails

- **Guardrails First**: Every guide enforces `## 1. Scope, ROE & Non-Destructive Guardrails` immediately after H1.
- **Rate Parity**: Every active CLI snippet enforces `<= 4 req/sec` (`--max-rate 4`, `-rl 4`, `-rate 4`, `--rate-limit 4`).
- **Isolation**: Unique `?bb_cb=<id>` cache-busters inline, owned test accounts only, local Foundry forks only, and RFC 2606 domains (`example.com`, `untrusted.example`).
- **Evidence Hygiene**: `verify=True` TLS validation, env-var credentials only, `<REDACTED>` tokens, and 100% NVD-linked CVEs.

---

## Getting Started

### Install by Tool (Opt-In — Never Modifies Engineering Context)

```bash
# Claude Code, Codex, OpenCode, Gemini CLI, Antigravity
npx github:aniket2348823/vesper-sec- --target claude       # global ~/.claude (or --scope project --dest <dir>)
npx github:aniket2348823/vesper-sec- --target codex
npx github:aniket2348823/vesper-sec- --target opencode     # isolated layout: 0 tokens in engineering skills/
npx github:aniket2348823/vesper-sec- --target gemini       # or --target antigravity

# Workspace-scoped setups (Cursor alwaysApply: false, Copilot, Windsurf, Cline, Roo, Generic)
npx github:aniket2348823/vesper-sec- --target cursor   --dest /path/to/workspace
npx github:aniket2348823/vesper-sec- --target copilot  --dest /path/to/workspace   # or windsurf | cline | roo | generic
```

### Native Plugin Channels & CLI Flags

```bash
# Claude Code Plugin Marketplace · Gemini CLI Extension · Open Agent Skills (~45-token opt-in router)
/plugin marketplace add aniket2348823/vesper-sec- && /plugin install vesper-sec@vesper-sec
gemini extensions install https://github.com/aniket2348823/vesper-sec-
npx skills add aniket2348823/vesper-sec-

# Preview, list targets, or uninstall cleanly
node bin/install.js --list
npx github:aniket2348823/vesper-sec- --target cursor --dest /path/to/workspace --dry-run
npx github:aniket2348823/vesper-sec- --target cursor --dest /path/to/workspace --uninstall
```

---

## Automated Verifier

```bash
node bug-bounty-skills/validate-bb.js
```

| Verification Dimension | Verified Result |
|---|---|
| **Strict Checks** | **`26 / 26 PASS`** (`0` failures; auto-discovers agent across all harness layouts) |
| **Suite Depth** | `46` guides · `107,150` words (`min 1,370W`, `avg 2,329W`) · `298` balanced code blocks |
| **Python & Live Fixtures** | **`98 / 98`** compiled (`py_compile`) · **`46 / 46`** offline self-test fixtures passing |
| **Structure & Safety** | `46/46` H1 + Guardrails-first + 1 non-empty Formal Standards · `0` rate/DoS/PoC violations |
| **References & CVEs** | **`264`** unique authoritative `https://` URLs (`485` total) · **`100%`** NVD-linked CVEs |

---

## Project Structure

```text
vesper-sec/
├── README.md                        # Suite overview, 5-gate workflow & setup guide
├── bin/install.js                   # Zero-dependency opt-in CLI installer (11 targets)
├── .claude-plugin/ · .cursor-plugin/ · .codex-plugin/ · gemini-extension.json
├── .cursor/rules/vesper-sec.mdc     # Opt-in Cursor rule (alwaysApply: false)
├── skills/vesper-sec/SKILL.md       # ~45-token opt-in router skill (skills.sh)
├── agents/bug-bounty.md             # Least-privilege primary agent (edit/shell/.env=ask)
└── bug-bounty-skills/
    ├── README.md                    # 4-tier classification & verification metrics
    ├── validate-bb.js               # 26-check strict structural, safety & fixture verifier
    ├── core/                        # 12 core AppSec, fp-check & CVSS reporting guides
    └── on-demand/                   # 34 specialist AppSec, defensive & governance guides
```

---

## Documentation

| Document | Purpose |
|---|---|
| [`agents/bug-bounty.md`](agents/bug-bounty.md) | Least-privilege primary agent, 5-Gate workflow & 46-guide routing table |
| [`bug-bounty-skills/README.md`](bug-bounty-skills/README.md) | 4-tier guide taxonomy & 26-check verification breakdown |
| [`bug-bounty-skills/core/poc-validator.md`](bug-bounty-skills/core/poc-validator.md) | 6-stage `fp-check` falsification gate & TLS-verified PoC templates |
| [`bug-bounty-skills/core/report-generator.md`](bug-bounty-skills/core/report-generator.md) | CVSS v3.1 & v4.0 rubric, anti-inflation gate & disclosure templates |

---

## License

Licensed under the **[MIT License](LICENSE)**. Copyright © 2026 VesperSec.

---

<p align="center">
  <sub>Built with ❤️ by <a href="https://github.com/aniket2348823">aniket2348823</a></sub>
</p>
