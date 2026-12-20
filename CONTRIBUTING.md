# Contributing to VesperSec

Contributions that strengthen authorized application security methodology, false-positive filtering (`fp-check`), defensive remediation guidance, offline Python verification fixtures, or harness installer reliability are welcome.

## Mandatory Guide Standards

Every guide under `bug-bounty-skills/core/` or `bug-bounty-skills/on-demand/` **must** satisfy all structural and safety invariants:

1. **Guardrails First**: Start with valid YAML frontmatter (no hardcoded `model:` or `tools:`), an `# H1` title, and `## 1. Scope, ROE & Non-Destructive Guardrails` as the very first H2.
2. **Strict Rate Parity (`<= 4 req/sec`)**: Every active CLI example (`nmap`, `nuclei`, `ffuf`, `feroxbuster`, `httpx`) must explicitly throttle to `<= 4 req/sec`.
3. **Non-Destructive & Safe Examples**:
   - No weaponized exploit kits, credential stuffing, DoS floods, active subdomain claiming, or persistence recipes.
   - Use RFC 2606 placeholder domains (`example.com`, `untrusted.example`) — never `attacker.com`.
   - Keep TLS verification enabled (`verify=True`) and read credentials strictly from environment variables.
4. **Verifiable Standards & CVEs**: Include **exact 1 non-empty Formal Standards section**, authoritative `https://` reference URLs, and link **100%** of cited CVEs directly to `https://nvd.nist.gov/vuln/detail/CVE-...`.
5. **Executable Offline Self-Test**: Ship a discrete Worked Example and an offline `assert`-tested Python triage fixture that compiles cleanly (`py_compile`) and passes offline execution.
6. **Opt-In Isolation**: Keep `vesper-sec` strictly opt-in across all 11 harness targets (`bin/install.js`) without modifying engineering `CLAUDE.md` or `AGENTS.md` files.

## Required Verification

Run the 26-check strict validator before opening any pull request — all 26 checks must pass with `0` failures:

```bash
node bug-bounty-skills/validate-bb.js
```

If you modify `bin/install.js` or any plugin/extension manifest, also verify:

```bash
node bin/install.js --list
node bin/install.js --target cursor --dest /tmp/vesper-smoke --dry-run
```

## Pull Request Guidelines

- Use clear, conventional commits (`fix(guides): ...`, `feat(validator): ...`, `docs(readme): ...`).
- Never include real target hostnames, live tokens, private program details, or unredacted findings in commits or fixtures.
