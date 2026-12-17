---
name: whitebox-code-audit
description: "Source-assisted & open-source VRP auditing modeled on Trail of Bits audit-context-building, entry-point-analyzer, differential-review, and variant-analysis with Semgrep/CodeQL."
---

# White-Box Source Code Audit & Variant Analysis Skill

> **Scope Ownership Note**: Use `on-demand/whitebox-code-audit.md` for full codebase auditing (`audit-context-building`, `entry-point-analyzer`, Semgrep sweeps); use `on-demand/zero-day-research.md` for targeted VRP patch-diffing and CVD coordination.

Use this skill for open-source bug bounties, Vulnerability Reward Programs (VRPs), decompiled mobile/Electron client bundles, or authorized white-box assessments. Combining Trail of Bits' structured code-auditing workflows with targeted Semgrep/CodeQL variant analysis catches complex authorization, parser, and business-logic flaws that black-box scanners miss completely.

## 1. Scope & Authorization Guardrails

- Confirm the exact repository, release tag/commit hash, and deployment configuration are explicitly in scope under the program's VRP or written engagement rules.
- **Reachability is mandatory**: Never report theoretical findings in dead code, test suites (`__tests__/`, `fixtures/`), dev-only scripts, or hardcoded constants. Every finding must trace cleanly from an **externally reachable untrusted entry point** to a security-sensitive sink in production configuration.

## 2. Trail of Bits 4-Stage White-Box Audit Methodology

### Stage 1 — Audit Context Building (Map Before Hunting)
Before searching for individual bugs, build a concise architectural map of the repository:
1. **Trust Boundaries**: Identify every authentication middleware, tenant-scoping wrapper, RBAC decorator, CSRF guard, and outbound-network proxy.
2. **Global Invariants & Safe Defaults**: Note which protections are global (e.g., Prisma/SQLAlchemy parameterized queries, React auto-escaping, global `requireAuth` middleware) so you focus 100% of effort on **escape hatches and exceptions** (`$queryRawUnsafe`, `dangerouslySetInnerHTML`, `skipAuth`, raw SQL builders, custom parsers).
3. **Data Models & Sensitive Assets**: Locate billing/ledger models, user/org membership tables, token/session stores, file upload handlers, and webhook/export pipelines.

### Stage 2 — Entry-Point Mapping (`entry-point-analyzer` Pattern)
Enumerate every externally reachable entry point across the codebase and build an authorization coverage table:

| Entry Point | File & Line | Auth Middleware | Tenant / Ownership Guard | High-Risk Sinks Reached |
|---|---|---|---|---|
| `POST /api/v2/invoices/:id/export` | `src/routes/invoices.ts:84` | `requireAuth` | Check `organizationId`! | HTML-to-PDF renderer (SSRF/XSS) |
| `PATCH /api/v1/users/:id` | `src/routes/legacy.ts:41` | `requireAuth` | **Missing role/owner check?** | `db.user.update(req.body)` (BOPLA!) |
| `POST /webhooks/stripe` | `src/webhooks/billing.ts:19` | Signature check | Verify raw-body HMAC! | Ledger credit mutation |

### Stage 3 — Differential Review (`differential-review` Pattern)
Recent security patches and high-churn feature commits are the richest source of regressions and incomplete fixes:
```bash
# Inspect recent security-relevant commits, auth changes, and new routes locally
git log -n 40 --oneline --grep='fix\|auth\|perm\|rbac\|security\|sanitize\|redirect\|ssrf' -i
git diff HEAD~20..HEAD --stat -- src/routes/ src/middleware/ src/auth/
```
When reviewing a patch commit, ask:
1. Did the fix patch **only one endpoint** while leaving sibling routes or legacy `/v1/` endpoints exposed?
2. Did the fix rely on **blocklisting** (e.g., regex filtering `../` or `localhost`) instead of canonical allowlisting?
3. Did the fix introduce an edge-case bypass (URL encoding, case folding, HTTP method override, GraphQL alias)?

### Stage 4 — Variant Analysis (`1 Bug -> N Bugs` with Semgrep)
Whenever you identify a missing guard, unsafe sink, or historical CVE pattern, immediately write a targeted Semgrep rule to hunt every sibling instance across the entire codebase:

```yaml
# semgrep-audit-rules.yml — targeted authorization & dangerous-sink variant rules
rules:
  - id: express-mutation-missing-auth-middleware
    languages: [javascript, typescript]
    severity: WARNING
    message: "State-changing Express route does not pass through requireAuth middleware; verify intentional public access."
    pattern-either:
      - pattern: $APP.post($PATH, $HANDLER)
      - pattern: $APP.put($PATH, $HANDLER)
      - pattern: $APP.patch($PATH, $HANDLER)
      - pattern: $APP.delete($PATH, $HANDLER)
    pattern-not: $APP.$METHOD($PATH, requireAuth, ...)

  - id: unsafe-raw-sql-interpolation
    languages: [javascript, typescript]
    severity: ERROR
    message: "Template-literal interpolation inside raw SQL query; verify parameterization."
    pattern-either:
      - pattern: $DB.$queryRawUnsafe(`...${$VAR}...`)
      - pattern: $DB.query(`...${$VAR}...`)

  - id: python-unsafe-yaml-load
    languages: [python]
    severity: ERROR
    message: "yaml.load without SafeLoader on potentially untrusted data."
    pattern: yaml.load($DATA)
```

```bash
# Execute targeted local audit & emit SARIF for structured triage (zero network traffic)
semgrep --config semgrep-audit-rules.yml --sarif -o whitebox-findings.sarif ./src
```

## 3. High-ROI Framework Sink Cheat Sheet

| Stack | High-Risk Escape Hatches to Grep First |
|---|---|
| **Node / TypeScript / Express / Next.js** | `$queryRawUnsafe`, `dangerouslySetInnerHTML`, `child_process.exec`, `vm.runInNewContext`, `res.redirect(req.query.*)`, `Object.assign(target, req.body)`, `jwt.decode` (without `verify`), `path.join(base, userInput)` without `.startsWith(base)` |
| **Python / Django / FastAPI / Flask** | `mark_safe`, `render_template_string`, `extra()` / `RawSQL`, `pickle.loads`, `yaml.load`, `subprocess.*(..., shell=True)`, `requests.get(user_url)` without canonical IP guard, missing `IsOwner` DRF permission |
| **Go** | `template.HTML`, `fmt.Sprintf` inside `db.Query`, `filepath.Join` traversal on untrusted zip/tar entries, `http.Client` following redirects to RFC1918, `subtle.ConstantTimeCompare` omitted on MAC checks |
| **Java / Spring Boot** | `ObjectInputStream`, SpEL `SpelExpressionParser`, `#` vs `$` in MyBatis, `ModelAttribute` mass assignment without `@InitBinder` allowlist, `DocumentBuilderFactory` without XXE feature flags, `permitAll()` wildcard path normalization |

## 4. Deep Source-to-Sink Taint & Authorization Audit Checklist

When tracing any externally reachable handler, systematically inspect these **five architectural break points** where real-world Critical/High CVEs consistently hide:

1. **Middleware Ordering & Route-Matching Edge Cases**:
   - Does the router normalize trailing slashes, URL-encoded slashes (`%2f`), uppercase letters (`/Admin`), or matrix parameters (`/admin;v=1`) *after* the authentication middleware already evaluated the raw path?
   - Are sub-routers mounted before global auth middleware (`app.use("/legacy", legacyRouter)` registered above `app.use(requireAuth)`)?
2. **ORM & Query-Builder Escape Hatches**:
   - Even in Prisma/TypeORM/SQLAlchemy/Hibernate codebases, search every raw query method, dynamic `ORDER BY` / `GROUP BY` sort column, JSONB path expression, and `findUnique({ where: { id } })` call missing `AND organizationId = req.auth.orgId`.
3. **Deserialization, Template & File-Archive Boundaries**:
   - Inspect every zip/tar extraction loop for **Zip Slip** (`entry.name` containing `../` not verified with canonical `.startsWith(destDir + path.sep)`).
   - Inspect every PDF/SVG/Markdown/DOCX converter for enabled external-entity resolution, headless-browser local file access, or server-side URL fetching without canonical IP filtering (`core/ssrf-hunter.md`).
4. **Cryptography & Auth Comparison Defects**:
   - Search for `jwt.decode(` (parses claims **without** signature verification!), `==` on HMAC/webhook signatures instead of `timingSafeEqual` / `hmac.compare_digest`, `Math.random()` / non-CSPRNG token generators, and hardcoded fallback secrets (`process.env.JWT_SECRET || "dev-secret"`).
5. **Async Job, Queue & Webhook Trust-Context Loss**:
   - Background workers (`BullMQ`, `Celery`, `Sidekiq`, `SQS`) frequently execute with elevated database/service credentials. Verify that job payloads carry and re-verify the initiating user's `organizationId` and permission scope rather than trusting arbitrary IDs queued from HTTP parameters.

## 5. Offline SARIF Triage & Deduplication Script

After running Semgrep or CodeQL locally, parse the SARIF output to filter test files and prioritize production reachable sinks:

```python
#!/usr/bin/env python3
"""Filter local Semgrep/CodeQL SARIF output to production code paths for manual fp-check."""
import json
import pathlib
import sys

EXCLUDE_PARTS = ("/test/", "/tests/", "/__tests__/", "/fixtures/", "/mocks/", "/docs/", "/examples/")
sarif = json.loads(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "whitebox-findings.sarif").read_text(encoding="utf-8"))

prod_hits = []
for run in sarif.get("runs", []):
    for res in run.get("results", []):
        rule_id = res.get("ruleId", "unknown")
        level = res.get("level", "warning")
        locs = res.get("locations", [])
        uri = locs[0]["physicalLocation"]["artifactLocation"]["uri"] if locs else ""
        line = locs[0]["physicalLocation"].get("region", {}).get("startLine", 0) if locs else 0
        norm_uri = "/" + uri.replace("\\", "/").lstrip("/")
        if any(ex in norm_uri.lower() for ex in EXCLUDE_PARTS):
            continue
        prod_hits.append((level.upper(), rule_id, f"{uri}:{line}", res.get("message", {}).get("text", "")[:90]))

print(f"Production white-box leads requiring source-to-sink fp-check: {len(prod_hits)}")
for lvl, rule, loc, msg in sorted(prod_hits)[:40]:
    print(f"  [{lvl:7}] {rule} @ {loc} — {msg}")
```

## 6. Cross-Language Secure Remediation Patterns

```python
# Safe Zip Extraction Guard (Prevents CWE-22 Zip Slip in Python archive processors)
import os, zipfile

def safe_extract_zip(zip_path: str, dest_dir: str) -> None:
    canonical_dest = os.path.realpath(dest_dir)
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            target = os.path.realpath(os.path.join(canonical_dest, member.filename))
            if not (target == canonical_dest or target.startswith(canonical_dest + os.sep)):
                raise ValueError(f"Blocked Zip Slip path: {member.filename}")
        zf.extractall(canonical_dest)
```

## 7. Auto-Reject Informative Filter

Do **NOT** report:
- Static-analysis alerts in `test/`, `mock/`, `docs/`, `scripts/dev/`, or unreachable dead helpers.
- Code patterns receiving strictly server-hardcoded constants with zero attacker-controlled data flow.
- Transitive `npm audit` / `pip-audit` advisories where the vulnerable symbol is never imported or invoked in production.
- Style nits, missing comments, or theoretical refactors without a concrete security boundary violation.

## 8. Formal Standards Mapping & Mandatory Verification Handoff

- **Standards**: `OWASP ASVS v4.0` (Full Verification Baseline), `OWASP Code Review Guide`, `CWE Top 25` (`CWE-22`, `CWE-79`, `CWE-89`, `CWE-285`, `CWE-502`, `CWE-639`, `CWE-918`), `ISO/IEC 29147` (Coordinated Disclosure), `SARIF v2.1.0`, `FIRST CVSS v4.0`, `Bugcrowd VRT`.
- **Mandatory Handoff**: Every white-box finding MUST include the complete **Source -> Middleware/Guard -> Sink** call trace AND pass end-to-end verification in `bug-bounty-skills/core/poc-validator.md` (`fp-check`) before drafting the submission and exact code patch with `bug-bounty-skills/core/report-generator.md`.

## 9. Worked White-Box Audit Case Study: Patch-Diffing a Partial Authorization Fix

1. **Differential Signal**: Running `git log --grep="auth"` reveals commit `a41f92` titled *"Add orgId check to invoice PDF export"* modifying `src/routes/v2/invoices.ts`.
2. **Sibling Variant Hypothesis**: Check `src/routes/v1/invoices.ts`, `src/graphql/resolvers/invoice.ts`, and `src/jobs/exportWorker.ts` to determine whether the exact same `db.invoices.findUnique({ where: { id } })` call still exists without `organizationId`.
3. **Semgrep Variant Sweep**: Write a 6-line Semgrep pattern matching `db.invoices.findUnique({ where: { id: $ID } })` without `organizationId` across the entire repo -> catches two unpatched sibling endpoints in 3 seconds.
4. **Reachability & End-to-End Proof**: Verify both sibling routes are mounted in `src/server.ts` without an outer tenant-scoping middleware, reproduce cleanly with owned test accounts `Org A` and `Org B`, and submit one unified root-cause report with the exact centralized repository-layer fix.

## 10. Source-Audit Triage Pitfalls (Avoid Wasting Time on Dead Leads)

| White-Box Observation | Why It Often Turns Out False Positive | Quick Disproof Check Before Reporting |
|---|---|---|
| Raw SQL call `db.query(sql)` | Input is strictly validated by an integer parser or enum allowlist upstream | Trace parameter backwards to exact HTTP entry point |
| `dangerouslySetInnerHTML` in React | String is passed through up-to-date `DOMPurify.sanitize()` or comes from static i18n bundle | Check exact call site & sanitizer config |
| Missing `requireAuth` on route handler | Global router-level `router.use(requireAuth)` is mounted earlier in `app.ts` | Read the parent router mount chain top-to-bottom |
| Unsafe `yaml.load()` in `scripts/` | Executed only by maintainers during CI build on trusted repo files | Confirm whether untrusted external input can ever reach the file |

## Output Format

- Report bounded scope & ROE authority, exact affected component/version, redacted read-only or benign verification evidence (with expected vs. observed results), root-cause CWE/standard mapping, concrete remediation diff, and `fp-check` verification status.

## Behavioral Rules & Authoritative References

1. **Guardrails first, non-destructive default.** Confirm written authorization before any check and never mutate production state during read-only audits.
2. **Redact all secrets & PII.** Replace tokens, cookies, and private identifiers with `<REDACTED>` before saving evidence.
3. **Mandatory `fp-check` handoff.** Validate every candidate finding via `bug-bounty-skills/core/poc-validator.md` before drafting with `bug-bounty-skills/core/report-generator.md`.
4. **Authoritative References**: [Trail of Bits Security Skills](https://github.com/trailofbits/skills), [OWASP Code Review Guide](https://owasp.org/www-project-code-review-guide/), [OWASP ASVS v4.0](https://owasp.org/www-project-application-security-verification-standard/), [Semgrep Documentation](https://semgrep.dev/docs/), [OASIS SARIF v2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html).

---
## Worked Example & Executable Offline Fixture

### Worked Redacted Example (4-Stage Source Audit & Semgrep Variant Rule)
- **Observation:** During Stage 2 entry-point mapping of an authorized Express repo, `router.get('/export/:id', exportHandler)` omitted the `requireTenantMatch` middleware present on all sibling routes. Stage 4 Semgrep rule scanned `48` route files and uncovered a second unprotected `/download/:id` route.
- **FP-Check Verdict:** `TRUE POSITIVE` (`CWE-862`); fixed by applying `requireTenantMatch` at router-mount level plus unit tests.

### Executable Offline SARIF High-Confidence Triage Filter (Self-Tested)
```python
def filter_sarif_results(results: list[dict]) -> list[dict]:
    return [
        r for r in results
        if r.get("level") in ("error", "warning")
        and not any(seg in r.get("file", "") for seg in ("/test/", "/tests/", "__mocks__"))
    ]

sample = [
    {"rule": "missing-authz", "level": "error", "file": "src/routes/export.ts"},
    {"rule": "missing-authz", "level": "error", "file": "src/test/export.spec.ts"},
    {"rule": "style-hint", "level": "note", "file": "src/routes/export.ts"},
]
assert len(filter_sarif_results(sample)) == 1
assert filter_sarif_results(sample)[0]["file"] == "src/routes/export.ts"
```
