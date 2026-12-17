---
name: zero-day-research
description: "Authorized source-code auditing & vulnerability research: Trail of Bits context-building, entry-point mapping, patch diffing, Semgrep variant analysis, and VRP triage."
---

# Authorized Vulnerability Research, Patch Diffing & Variant Analysis

## 1. Scope, ROE & Authorized Local-Lab Guardrails

- **Written authorization & local-lab boundary required.** Conduct fuzzing, patch diffing, and novel vulnerability research **strictly** against authorized VRP/open-source targets in local, isolated lab environments. Never run fuzzers or unverified crash inputs against live production services.
- **Ownership Split vs. `whitebox-code-audit.md`:**
  - Use **`bug-bounty-skills/on-demand/whitebox-code-audit.md`** for full-codebase application audits, Semgrep/CodeQL rule engineering, and systematic entry-point-to-sink mapping across an engagement repository.
  - Use **`zero-day-research.md`** (this guide) for **CVE root-cause decomposition, security patch diffing, regression/incomplete-fix hunting, local coverage-guided fuzzing (AFL++/libFuzzer/Honggfuzz/OSS-Fuzz), and coordinated vulnerability disclosure (ISO/IEC 29147)**.
- **Benign proof only.** Demonstrate root cause and reachability with minimal, reproducible, non-destructive inputs in local lab builds. Never build weaponized exploit chains, webshells, or persistence payloads.
- **Auto-Reject Informative / OOS Filter:** Drop unreachable dead-code bugs, theoretical flaws lacking a verified attacker-controlled entry point, duplicate CVEs already patched on maintained branches, and crashes requiring unrealistic local root preconditions.
- **Mandatory Handoff:** Validate every candidate via `bug-bounty-skills/core/poc-validator.md` (`fp-check`) before disclosure via `bug-bounty-skills/core/report-generator.md`.

---

## 2. High-Value Source-Audit & Framework Research Surfaces

### 2.1 Universal Sink & Trust-Boundary Patterns
- **Execution & evaluation sinks:** Untrusted arguments reaching dynamic code evaluation, OS process execution (`ProcessBuilder`, `subprocess.run(..., shell=True)`, `child_process.exec`), or expression engines.
- **Deserialization entry points:** Unfiltered object streams (`ObjectInputStream`, `unserialize()`, `pickle.loads()`, `Marshal.load()`, custom JSON revivers).
- **Dynamic query construction:** String interpolation in SQL, ORM raw escape hatches (`extra()`, `raw()`, `RawSQL()`, `text()`, `sequelize.literal()`), or dynamic `ORDER BY`/`GROUP BY` identifiers.
- **Template & file-path sinks:** User input passed to template compilation (`render_template_string()`, dynamic view names) or file reads/writes lacking canonical path containment (`os.path.realpath` prefix verification).
- **Auth / AuthZ logic flaws:** Early returns, fail-open conditionals, loose type comparisons, non-constant-time token checks, missing route middleware, and tenant-ID scoping omissions.

### 2.2 Framework-Specific Research Surfaces
- **React / Next.js:** Audit React Server Components (RSC) Flight serialization boundaries, `"use server"` Server Actions for missing auth/input validation, edge-middleware vs. origin routing discrepancies, `getServerSideProps` SSRF/cache keys, and `/app/api/` route handlers.
- **Django / Flask / FastAPI:** Audit Django ORM `extra()`/`raw()`/`RawSQL()` and custom admin actions, Flask `render_template_string()` / debug-mode exposure, and FastAPI/Pydantic custom validators or type-coercion bypasses.
- **Spring / Java:** Audit SpEL evaluation in annotations/Thymeleaf view names, exposed `/actuator/*` endpoints, `@ModelAttribute` data binding without `@InitBinder` allowlists, and Spring Security path-matching inconsistencies.
- **PHP (Laravel / Symfony / WordPress / Magento):** Audit `APP_DEBUG` exposure, mass-assignment `$guarded`/`$fillable` gaps, Symfony `_fragment` signing/exposure, plugin REST permission callbacks (`permission_callback`), and XML layout/config parsers.
- **Emerging Surfaces (2025–2026):**
  - **AI-integrated apps:** Untrusted LLM outputs rendered into HTML/Markdown without sanitization, indirect prompt injection crossing privileged tool-call boundaries, and cross-tenant RAG document retrieval leaks.
  - **Edge runtimes:** Cloudflare Workers / Vercel Edge middleware parser differentials relative to origin servers, cache-key mismatches, and `revalidatePath()`/`revalidateTag()` abuse.

---

## 3. Patch Diffing, Variant Analysis & Local Fuzzing Methodology

### 3.1 Security Patch Diffing & Incomplete-Fix Hunting
1. **Locate security commits:** Pull vendor advisories, changelogs, or git history (`git log -n 25 --oneline --grep='security|fix|auth|bypass|sanitize' -i`).
2. **Diff pre-patch vs. post-patch:** Use `git diff` for source or Ghidra Version Tracking / BinDiff / Diaphora for authorized local binaries.
3. **Abstract the root cause:** Identify whether the fix used a fragile denylist (e.g., blocking `../` without canonicalization or blocking one encoding while missing URL/Unicode normalization) instead of a structural fix.
4. **Test sibling paths & regressions:** Search the entire codebase for parallel endpoints, alternate protocols (HTTP/2, WebSocket, GraphQL, batch APIs), or older branches that missed the patch.

Example CVE variant-hunting pattern:
```text
Known CVE: Dynamic SQL injection in /api/users?sort=name (unparameterized ORDER BY)
Abstracted Pattern: User-controlled identifier concatenated into SQL clause
Sibling Variants to Audit:
  - Other list endpoints accepting sort/order/dir parameters
  - Dynamic GROUP BY, HAVING, or column-projection selectors
  - CSV/PDF export endpoints reusing separate raw-SQL query builders
```

### 3.2 Coverage-Guided Local Fuzzing & Static Tooling
Run fuzzers strictly against local, authorized open-source builds with sanitizers enabled:
```bash
# AFL++ — local coverage-guided fuzzing
afl-fuzz -i input_corpus -o output -m none -- ./target_binary @@

# libFuzzer — in-process LLVM fuzzing with ASan + UBSan
clang -g -O1 -fsanitize=fuzzer,address,undefined target_fuzz.c -o fuzzer
./fuzzer corpus/ -max_total_time=3600

# Honggfuzz — local feedback-driven fuzzing
honggfuzz -i input/ -o output/ -- ./target_binary
```
- **Static & Semantic Analysis Tools:** Semgrep (fast AST variant rules across repos), CodeQL (interprocedural taint tracking), Joern (Code Property Graphs: AST + CFG + PDG), and OSS-Fuzz integration for continuous open-source fuzzing.
- **Structured Input Edge-Case Matrix (for local parser/API fuzzing):**
  - Type confusion (array/object/null where scalar expected), integer boundaries (`0`, `-1`, `INT_MAX`, `INT64_MAX`), deep JSON/XML recursion limits, mixed `Content-Type` headers, and Unicode/encoding normalization differentials.

### 3.3 Impact Analysis & Responsible Chaining Rules
- Map each verified primitive independently (e.g., authz bypass, SSRF, info leak) so every link in a multi-step finding has its own root cause and concrete patch.
- Never inflate severity with speculative or unverified links; follow `bug-bounty-skills/on-demand/exploit-guide.md` and `bug-bounty-skills/core/report-generator.md` as the sole CVSS authority.

---

## 4. Self-Testing Patch-Diff Blocklist Detector (Offline)

```python
import re

WEAK_PATCH_PATTERNS = [
    ("naive-dotdot-replace", r"\.replace\(\s*['\"]\.\./['\"]\s*,\s*['\"]['\"]\s*\)"),
    ("naive-script-strip", r"\.replace\(\s*['\"]<script>['\"]\s*,\s*['\"]['\"]\s*\)"),
    ("naive-localhost-block", r"in\s*\[\s*['\"]localhost['\"]\s*,\s*['\"]127\.0\.0\.1['\"]\s*\]"),
]

def flag_incomplete_patches(diff_text: str) -> list[str]:
    added = "\n".join(
        line[1:] for line in diff_text.splitlines()
        if line.startswith("+") and not line.startswith("+++")
    )
    return [name for name, pat in WEAK_PATCH_PATTERNS if re.search(pat, added, re.IGNORECASE)]

# Self-test fixtures (offline)
BAD_DIFF = """
+++ b/app/files.py
+    safe_path = user_path.replace("../", "")
+    if host in ["localhost", "127.0.0.1"]:
+        raise ValueError("blocked")
"""
GOOD_DIFF = """
+++ b/app/files.py
+    resolved = os.path.realpath(os.path.join(BASE_DIR, user_path))
+    if not resolved.startswith(os.path.realpath(BASE_DIR) + os.sep):
+        raise ValueError("path outside base directory")
"""
assert set(flag_incomplete_patches(BAD_DIFF)) == {"naive-dotdot-replace", "naive-localhost-block"}
assert flag_incomplete_patches(GOOD_DIFF) == []
```

---

## 5. Worked Redacted Example (Incomplete Patch Variant)

- **Target:** Authorized open-source Node.js file-preview service (local lab checkout `v2.4.1`).
- **Patch Diff Observation:** Commit `a1b2c3d` fixed `CVE-2025-XXXX` in `GET /api/preview` by switching to `path.resolve` + `startsWith(BASE_DIR + path.sep)`, but variant search via Semgrep found `GET /api/export/thumb` still using `userPath.replace('../', '')` (bypassable via `....//`).
- **FP-Check (`core/poc-validator.md`):** Reproduced in local Docker lab reading a benign canary file inside a test parent directory; verified route is externally reachable with a standard user account. Verdict: **`TRUE POSITIVE`**.
- **Disclosure (ISO/IEC 29147):** Reported privately to the vendor CNA with minimal reproducer, Semgrep rule covering all file-read handlers, and canonical path-containment patch; agreed to a 90-day disclosure window.

---

## 6. Output Format

### Research Summary
- **Target & Version:** Project, commit/tag, build flags/sanitizers, local lab environment.
- **Methodology:** Patch diffing / Variant analysis / Local fuzzing / Semantic taint review.
- **Coverage:** Audited entry points, fuzz duration/corpus stats, Semgrep/CodeQL rules executed.

### Vulnerability & Root Cause
- **CWE & Affected Versions:** Exact CWE ID, vulnerable function/file/line, version range.
- **Minimal Reproducer:** Deterministic local lab steps and redacted trace/sanitizer stack (zero weaponization).
- **Sibling Variants:** Any parallel code paths sharing the same pattern.

### Coordinated Disclosure & Remediation
- **CVSS & Disclosure:** Sole CVSS v3.1/v4.0 scoring via `core/report-generator.md`; ISO/IEC 29147 90-day timeline.
- **Structural Fix:** Exact code diff eliminating the vulnerability class (not a fragile denylist) + regression test + Semgrep rule.

---

## 7. Behavioral Rules & Authoritative References

1. **Authorized local lab only.** Never fuzz live production systems or weaponize PoCs.
2. **Coordinate disclosure responsibly.** Follow ISO/IEC 29147 / program SLA timelines (standard 90-day window) and verify vendor patches for completeness.
3. **Multiply value through variant analysis.** Never stop at one instance — turn every confirmed root cause into a reusable Semgrep/CodeQL query across the codebase.
4. **Verify reachability via `fp-check`** (`bug-bounty-skills/core/poc-validator.md`) before reporting (`bug-bounty-skills/core/report-generator.md`).
- **Standards**: ISO/IEC 29147 Vulnerability Disclosure (https://www.iso.org/standard/72311.html), ISO/IEC 30111 Vulnerability Handling (https://www.iso.org/standard/69725.html), NIST SP 800-218 SSDF (https://csrc.nist.gov/pubs/sp/800/218/final), Google OSS-Fuzz (https://google.github.io/oss-fuzz/), MITRE CWE Top 25 (https://cwe.mitre.org/top25/), OWASP ASVS (https://owasp.org/www-project-application-security-verification-standard/), FIRST CVSS v4.0 (https://www.first.org/cvss/v4.0/specification-document).

---
## Top-Hunter Triage Edge & Duplicate-Avoidance Matrix

| Check First (High-ROI / Low-Duplicate) | Skip or Deprioritize (Duplicate / N/A Trap) |
|---|---|
| Incomplete security patches (recent CVE fix commits using naive denylists) & sibling endpoints missed by the patch | Unreachable dead-code functions with no externally controllable entry point |
| Turning one confirmed bug into a Semgrep AST variant query across the full repo | Running live fuzzers against production endpoints (prohibited — local lab only) |
| Edge-vs-origin middleware mismatches and RSC / Server Action auth gaps | Duplicate CVEs already patched on maintained release branches |
