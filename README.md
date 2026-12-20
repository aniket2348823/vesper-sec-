# VesperSec (`vesper-sec`) — Universal Authorized Bug-Bounty & AppSec Suite

A battle-tested, guardrails-first authorized bug-bounty, AppSec, VRP-triage, defensive-hardening, and hard-boundary governance suite (`46` guides + `1` least-privilege primary agent) that works in **any AI coding harness** — **Claude Code, Cursor, OpenAI Codex CLI, OpenCode, GitHub Copilot, Windsurf, Cline, Roo Code, Gemini CLI / Antigravity, and any Markdown/`AGENTS.md` tool**.

Designed with **strict opt-in isolation** so the 46 deep security guides never bloat standing engineering context.

---

## Install in Any Coding Setup

### 1. Full Universal Install (Recommended — Installs Agent + 46 Guides + Opt-In Router)
```bash
# Pick any of 11 targets: claude, cursor, codex, copilot, windsurf, cline, roo, gemini, antigravity, opencode, generic
npx github:aniket2348823/vesper-sec- --target claude
```
*(Optional lightweight router-only install via `skills.sh`: `npx skills add aniket2348823/vesper-sec-` — installs the ~45-token `skills/vesper-sec/SKILL.md` router; pair with the full command above to download the 46 local guides in `bug-bounty-skills/`.)*

### 2. Native Harness Plugin / Extension Installs
| Coding Setup | Native 1-Command Install |
|---|---|
| **Claude Code** | `/plugin marketplace add aniket2348823/vesper-sec-`<br>`/plugin install vesper-sec@vesper-sec` |
| **Cursor** *(opt-in `alwaysApply: false`)* | Native `.cursor-plugin/plugin.json` + `.cursor/rules/vesper-sec.mdc`, or:<br>`npx github:aniket2348823/vesper-sec- --target cursor` |
| **OpenAI Codex CLI** | Native `.codex-plugin/plugin.json`, or:<br>`npx github:aniket2348823/vesper-sec- --target codex` |
| **Gemini CLI** | `gemini extensions install https://github.com/aniket2348823/vesper-sec-` |
| **GitHub Copilot** | `npx github:aniket2348823/vesper-sec- --target copilot` |
| **Windsurf** | `npx github:aniket2348823/vesper-sec- --target windsurf` |
| **Cline / Roo Code** | `npx github:aniket2348823/vesper-sec- --target cline` *(or `--target roo`)* |
| **Antigravity** | `npx github:aniket2348823/vesper-sec- --target antigravity` |
| **OpenCode v2** *(zero-leak isolated layout)* | `npx github:aniket2348823/vesper-sec- --target opencode` |
| **Any Markdown / `AGENTS.md` Tool** | `npx github:aniket2348823/vesper-sec- --target generic` |

> **Zero-dependency, opt-in installer:** `bin/install.js` uses only Node.js built-ins, never touches your existing engineering `CLAUDE.md` / `AGENTS.md`, and supports `--list`, `--dry-run`, `--scope global|project`, `--dest <dir>`, and `--uninstall`.

---

## Repository Structure

```text
vesper-sec/
├── README.md                  # Universal install matrix & 5-Gate workflow
├── package.json               # name: "vesper-sec", bin: { "vesper-sec": "./bin/install.js" }
├── bin/install.js             # Zero-dependency universal opt-in CLI installer (11 targets)
├── .claude-plugin/            # Native Claude Code plugin & marketplace manifests
├── .cursor-plugin/            # Native Cursor plugin manifest (+ opt-in .cursor/rules/vesper-sec.mdc)
├── .codex-plugin/             # Native OpenAI Codex plugin manifest
├── gemini-extension.json      # Native Gemini CLI extension manifest
├── skills/vesper-sec/SKILL.md # Lean ~45-token opt-in router skill (auto-discovered by `npx skills add`)
├── agents/
│   └── bug-bounty.md          # Least-privilege primary agent (edit/shell/.env = ask, subagent = deny)
├── bug-bounty-skills/
│   ├── README.md              # Detailed metrics & 4-tier guide breakdown
│   ├── validate-bb.js         # Automated 26-check verifier (structure, safety, rate-caps, NVD links, py_compile, 46 self-tests)
│   ├── core/                  # 12 core AppSec, validation (fp-check) & CVSS reporting guides
│   └── on-demand/             # 34 specialist guides (18 AppSec + 11 defensive/closure + 5 governance)
└── .github/workflows/ci.yml   # Automated GitHub Actions verification CI
```

---

## Key Capabilities & Safety Architecture

- **5-Gate Mandatory Workflow**: Scope/ROE Preflight (`<= 4 req/sec`) → Auto-Reject Informative/OOS Filter → Skill-Guided Investigation → Devil's-Advocate 6-Stage `fp-check` Falsification (`core/poc-validator.md`) → Triage-Ready CVSS v3.1/v4.0 Disclosure & Clean Closure (`core/report-generator.md` + `on-demand/post-exploitation.md`).
- **Least-Privilege Primary Agent**: `agents/bug-bounty.md` gates `edit`, `shell`, and `.env` reads behind `effect: ask`, denies `subagent` fan-out, and uses targeted section reads to stay within context budgets.
- **Guardrails-First Structure**: Every guide opens with an H1 heading followed immediately by `## 1. Scope, ROE & Non-Destructive Guardrails`, an Auto-Reject Informative filter, a Worked Redacted Example, an executable offline Python self-test fixture, `## Output Format`, `## Behavioral Rules`, and authoritative OWASP/NIST/RFC/CIS/NVD/CWE links.
- **Verified Suite Metrics (`26/26` validator checks passing)**: `46` guides, `107,150` words (`min 1,370W`, `avg 2,329W`), `298` balanced code blocks (`98/98` Python blocks compiled, `46/46` offline self-test fixtures executed and passing), `264` unique authoritative URLs (`485` total, 100% NVD-linked CVEs), `0` rate-limit/safety contradictions, and `46/46` exact single Formal Standards sections.

---

## Verification

Run from the repository root (or your installation root):

```bash
node bug-bounty-skills/validate-bb.js
```
