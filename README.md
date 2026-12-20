# VesperSec (`vesper-sec`)

Authorized bug-bounty, AppSec, VRP-triage, defensive-hardening, and hard-boundary governance suite for **OpenCode** (`46` guides + `1` primary agent).

Designed to drop cleanly into any OpenCode config root alongside an engineering team without leaking standing tokens into `skills/`.

## What's Included

```text
vesper-sec/
├── README.md                  # Suite overview, installation & 5-Gate workflow
├── agents/
│   └── bug-bounty.md          # Least-privilege primary agent (edit/shell/.env = ask, subagent = deny)
└── bug-bounty-skills/
    ├── README.md              # Detailed metrics & 4-tier guide breakdown
    ├── validate-bb.js         # Automated 26-check verifier (structure, safety, rate-caps, NVD links, py_compile, 46 self-tests)
    ├── core/                  # 12 core AppSec, validation (fp-check) & CVSS reporting guides
    └── on-demand/             # 34 specialist guides (18 AppSec + 11 defensive/closure + 5 governance)
```

## Key Capabilities & Safety Architecture

- **5-Gate Mandatory Workflow**: Scope/ROE Preflight (`<= 4 req/sec`) → Auto-Reject Informative/OOS Filter → Skill-Guided Investigation → Devil's-Advocate 6-Stage `fp-check` Falsification (`core/poc-validator.md`) → Triage-Ready CVSS v3.1/v4.0 Disclosure & Clean Closure (`core/report-generator.md` + `on-demand/post-exploitation.md`).
- **Least-Privilege Primary Agent**: `agents/bug-bounty.md` gates `edit`, `shell`, and `.env` reads behind `effect: ask`, denies `subagent` fan-out, and uses targeted section reads to stay within context budgets.
- **Guardrails-First Structure**: Every guide opens with an H1 heading followed immediately by `## 1. Scope, ROE & Non-Destructive Guardrails`, an Auto-Reject Informative filter, a Worked Redacted Example, an executable offline Python self-test fixture, `## Output Format`, `## Behavioral Rules`, and authoritative OWASP/NIST/RFC/CIS/NVD/CWE links.
- **Verified Suite Metrics (`26/26` validator checks passing)**: `46` guides, `107,150` words (`min 1,370W`, `avg 2,329W`), `298` balanced code blocks (`98/98` Python blocks compiled, `46/46` offline self-test fixtures executed and passing), `264` unique authoritative URLs (`485` total, 100% NVD-linked CVEs), `0` rate-limit/safety contradictions, and `46/46` exact single Formal Standards sections.

## Installation (OpenCode)

Copy `agents/bug-bounty.md` and `bug-bounty-skills/` into your OpenCode config root (`~/.config/opencode/`):

```bash
cp agents/bug-bounty.md ~/.config/opencode/agents/
cp -r bug-bounty-skills ~/.config/opencode/
```

## Verification

Run from the repository root (or your OpenCode config root):

```bash
node bug-bounty-skills/validate-bb.js
```
