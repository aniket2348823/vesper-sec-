---
name: supply-chain
description: "Authorized CI/CD & software supply-chain auditing: GitHub Actions workflow review, SLSA provenance, lockfile integrity, and safe non-squatting dependency-confusion verification."
---

# Authorized CI/CD & Software Supply-Chain Auditing

## 1. Scope, ROE & Strict Non-Squatting Guardrails

- **Written authorization required.** Only audit repositories, CI/CD workflows, package manifests, registries, and build pipelines explicitly in program scope.
- **Strict Non-Squatting Guardrail (CRITICAL):** **NEVER publish a squatting package to public npm, PyPI, RubyGems, NuGet, or Maven Central** to "prove" dependency confusion unless the program explicitly authorizes public package publication in writing with a designated namespace. Prove the gap safely via **static manifest evidence + public registry `404 Not Found` check + absence of `.npmrc`/`pip.conf`/scoped registry pinning**.
- **Benign CI/CD verification only.** Never exfiltrate production CI secrets, push modified artifacts, create rogue IAM principals, or tamper with live build caches or release tags. Prove expression-injection or workflow-privilege gaps via static AST/YAML review and benign read-only evidence (`echo`/local simulation).
- **Auto-Reject Informative / OOS Filter:** Drop unclaimed internal package names mentioned only in dead docs/comments, properly scoped and pinned private registries (`@org:registry=...`), unexploitable `npm audit` dev-dependency advisories, and theoretical typosquatting without an active build-pipeline gap.
- **Mandatory Handoff:** Confirm reachable CI/release privilege impact via `bug-bounty-skills/core/poc-validator.md` (`fp-check`) before reporting via `bug-bounty-skills/core/report-generator.md`.

---

## 2. Core Supply-Chain Audit Surfaces

### 2.1 Dependency Confusion & Registry Resolution
- **Root cause:** Organizations declare internal/private package names without strict registry scoping; if a package manager queries public and private registries together and prefers the higher semver, an unclaimed public name can shadow the private artifact.
- **Read-only discovery sources:**
  - `package.json`, `requirements.txt`, `pyproject.toml`, `pom.xml`, `go.mod`, `Gemfile` exposed in scoped repos, build logs, or public JS source maps.
  - `.npmrc` / `pip.conf` / `settings.xml` showing mixed registry precedence (e.g., `pip --extra-index-url` instead of `--index-url`).
  - Unscoped internal naming patterns (`company-auth-utils` vs. scoped `@company/auth-utils`) and bundled `require()`/`import` names in client JS.
- **Ecosystem-specific checks:**
  - **npm:** Verify whether `@scope:registry=` is pinned in `.npmrc` and whether unscoped internal names exist on `https://registry.npmjs.org/<name>` (`404` indicates unclaimed public namespace).
  - **PyPI:** Audit CI scripts for `--extra-index-url` (mixes public PyPI with private index) instead of a private caching proxy or `--index-url` with hash-pinned `requirements.txt` (`--require-hashes`).
  - **Maven:** Inspect `<repositories>` ordering and group-ID ownership verification in `pom.xml` / `settings.xml`.
  - **Go modules:** Check for `GOPROXY=direct`, overly broad `GOPRIVATE`, or `GONOSUMCHECK=*` disabling checksum database verification (`sum.golang.org`).

### 2.2 Typosquatting & Namespace Hijacking (Defensive Audit)
- **Typosquat risk patterns to flag in lockfiles & manifests:** Transpositions (`reqeust`), missing/extra characters, hyphen/underscore swaps (`lodash-utils` vs. `lodash_utils`), scope drops (`@angular/core` vs. `angular-core`), and homoglyphs (`tensorfIow`).
- **Repo jacking:** Dependencies pinned to a GitHub URL whose owner renamed their account without a redirect reservation. Verify active repository ownership and commit-SHA pinning.
- **Starjacking & dormant namespaces:** Newly registered packages linking unrelated popular GitHub repositories or claiming expired registry accounts.
- **Audit tooling:** `npm audit`, `pip-audit`, `osv-scanner`, `socket.dev`, `trivy fs`, `syft` (SBOM generation).

### 2.3 Package Manifest & Lockfile Integrity
- **Install-time lifecycle hooks to review:** `preinstall`, `postinstall`, `prepare` in npm; `setup.py` custom `cmdclass` in PyPI; Maven `<build>` plugins. Flag unexpected compiled binaries, obfuscated/base64 payloads, conditional CI-only triggers, or bidirectional Unicode (RTLO, `U+202E`) tricks in third-party diffs.
- **Lockfile tampering (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`):**
  - Audit PR diffs for modified `resolved` tarball URLs pointing outside the trusted registry or mismatched `integrity` SRI hashes (`sha512-...`).
  - Verify CI uses `npm ci --ignore-scripts` (or strict lockfile freeze flags like `pip install --require-hashes`) rather than mutable `npm install`.

### 2.4 CI/CD Pipeline Security Auditing

#### GitHub Actions
- **Expression injection (`CWE-94` / `CWE-78`):** Untrusted event fields interpolated directly inside `run:` blocks (`github.event.pull_request.title`, `issue.body`, `comment.body`, `head_ref`, `workflow_dispatch` inputs):
```yaml
# VULNERABLE — untrusted PR metadata interpolated directly into shell
run: echo "PR Title: ${{ github.event.pull_request.title }}"

# SAFE — pass via environment variable and quote strictly
env:
  PR_TITLE: ${{ github.event.pull_request.title }}
run: printf '%s\n' "$PR_TITLE"
```
- **Privileged trigger + untrusted checkout (`CWE-829`):** `on: pull_request_target` combined with `actions/checkout` checking out `${{ github.event.pull_request.head.sha }}` or `head.ref` executes untrusted fork code with repository write tokens and secrets.
- **Over-broad `GITHUB_TOKEN` & GitHub App tokens:** Check whether workflows omit top-level `permissions: read-all` or grant `contents: write` / `id-token: write` to untrusted PR jobs.
- **Unpinned third-party actions:** Actions referenced by mutable tags (`@v3`, `@main`) instead of full 40-char commit SHAs.
- **Self-hosted runners & reusable workflows:** Check whether public-repo PRs can trigger jobs on persistent self-hosted runners with internal VPC/cloud metadata access, or whether reusable workflows inherit overly broad secrets (`secrets: inherit`).

#### Jenkins & GitLab CI
- **Jenkins:** Audit exposed `/script` Groovy console access controls, untrusted PR execution of modified `Jenkinsfile` pipelines, unvalidated build parameters interpolated into `sh "..."` double-quoted Groovy strings, `withCredentials` masking hygiene, and agent-to-controller isolation (`Agent -> Controller Access Control`).
- **GitLab CI:** Audit whether fork merge requests can modify `.gitlab-ci.yml` on privileged runners, verify protected CI variables are restricted to protected branches/tags only, check job-artifact integrity, and verify Docker-in-Docker (DinD) service isolation.

### 2.5 Container, IaC, AI/ML & Workstation Supply Chain
- **Container images:** Check base images for mutable tags (`:latest`, `:18-alpine`) vs. immutable `@sha256:` digests, verify `cosign` / Sigstore signature enforcement, and review registry push permissions.
- **Terraform / IaC providers:** Verify `required_providers` constraints and committed `.terraform.lock.hcl` checksum files so typosquatted or unverified provider binaries cannot be substituted during `terraform init`.
```hcl
# SAFE — explicit official namespace + version constraint paired with .terraform.lock.hcl
terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.70"
    }
  }
}
```
- **AI/ML model artifacts:** Flag PyTorch `.pt`/`.bin`/`.pkl`/`.joblib` loading via `torch.load(..., weights_only=False)` or fallback from SafeTensors to pickle; verify Hugging Face model revisions are pinned by commit SHA and model cards/checksums are verified.
- **IDE extensions & workstation trust:** Audit mandatory workspace `.vscode/extensions.json` recommendations for publisher verification and unpinned dependencies; on Windows desktop builds, check DLL search-order hardening (`SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`) and Authenticode signature checks.

---

## 3. SLSA v1.0 Maturity Assessment Matrix

| SLSA Build Level | Requirement | Read-Only Audit Check |
|---|---|---|
| **Build L1** | Provenance exists documenting how the artifact was built | Verify automated build manifests & provenance JSON exist in release artifacts |
| **Build L2** | Hosted build platform generates signed provenance | Verify managed CI generates signed provenance (`cosign` / GitHub Artifact Attestations) |
| **Build L3** | Hardened, isolated build platform with non-falsifiable provenance | Verify ephemeral isolated runners, SHA-pinned actions, OIDC short-lived signing, no secret leakage to untrusted builds |
| **Build L4 (Target)** | Hermetic, reproducible builds + two-person review | Verify offline/hermetic dependency mirror, reproducible hashes, branch-protection 2-reviewer enforcement |

---

## 4. Self-Testing Static GitHub Actions & Manifest Auditor (Offline)

```python
import re

WORKFLOW_CHECKS = [
    ("prt-head-checkout", r"pull_request_target[\s\S]{0,600}head\.(sha|ref)"),
    ("unquoted-expr-in-run", r"run:\s*.*\$\{\{\s*github\.event\.(pull_request|issue|comment)\."),
    ("unpinned-action-tag", r"uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@(?!([0-9a-f]{40})\b)\S+"),
    ("missing-least-priv-perms", r"permissions:\s*write-all"),
]

def audit_workflow_yaml(yaml_text: str) -> list[str]:
    findings = []
    for rule_id, pattern in WORKFLOW_CHECKS:
        if re.search(pattern, yaml_text, re.IGNORECASE):
            findings.append(rule_id)
    return findings

# Self-test fixture (offline verification)
VULN_WF = """
on: pull_request_target
permissions: write-all
jobs:
  pr:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo ${{ github.event.pull_request.title }}
"""
SAFE_WF = """
on: pull_request
permissions:
  contents: read
jobs:
  pr:
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: printf '%s\\n' "$PR_TITLE"
"""
assert set(audit_workflow_yaml(VULN_WF)) == {
    "prt-head-checkout",
    "unquoted-expr-in-run",
    "unpinned-action-tag",
    "missing-least-priv-perms",
}
assert audit_workflow_yaml(SAFE_WF) == []
```

Quick local grep across a cloned repository:
```bash
grep -rnE 'pull_request_target|github\.event\.(issue|pull_request|comment)\.|head\.sha|head\.ref|write-all' \
  .github/workflows/
```

---

## 5. Worked Redacted Example

- **Target:** Public repository `org/web-portal` workflow `.github/workflows/pr-labeler.yml` (in scope).
- **Evidence:** Workflow triggers on `pull_request_target`, checks out `${{ github.event.pull_request.head.ref }}`, runs `npm ci`, and inherits default write `GITHUB_TOKEN` without a `permissions:` block. Static verification confirms `package.json` lifecycle scripts execute inside the privileged workflow context.
- **FP-Check (`core/poc-validator.md`):** Verified workflow is active on default branch, fork PRs trigger `pull_request_target`, and repository setting does not restrict `GITHUB_TOKEN` to read-only. Verdict: **`TRUE POSITIVE`**.
- **Remediation:** Split into an unprivileged `pull_request` build job and a separate `workflow_run` job that reads only sanitized non-executable metadata, pin all actions by 40-char SHA, and declare `permissions: { contents: read }`.

---

## 6. Output Format

### Supply-Chain Surface Summary
- **Dependencies & Registries:** Package manager(s), scoped vs. unscoped private names, lockfile/hash pinning, SBOM coverage.
- **CI/CD & Provenance:** Platform, runner isolation, `GITHUB_TOKEN`/OIDC permissions, SLSA v1.0 level.
- **Containers / IaC / ML:** Digest pinning, image signing (`cosign`), `.terraform.lock.hcl`, SafeTensors enforcement.

### Verified Finding
- **Class & CWE:** e.g., CI Expression Injection (`CWE-94`) / Untrusted Control Sphere (`CWE-829`) / Unscoped Internal Dependency (`CWE-427`).
- **Evidence:** Exact file path, line numbers, redacted manifest/workflow excerpt, static verification output (zero squatting or secret exfiltration).
- **Blast Radius:** Developer workstation / CI runner / Release artifacts / Production deployment.
- **Remediation:** Concrete diff (SHA-pinned actions, `env:` binding, `.npmrc` private registry scoping, `npm ci`, SLSA L3 signing).

---

## 7. Formal Standards Mapping & Behavioral Rules

1. **Never squat public registries** without explicit written authorization; static manifest + `404` proof is sufficient and safe.
2. **Never dump or reuse CI secrets**; confirm reachability through static config review and benign read-only proof.
3. **Map full trust boundaries** (lockfile -> CI runner -> artifact signing -> deployment) and pair every finding with an SLSA v1.0 maturity recommendation.
4. **Verify via `fp-check`** (`bug-bounty-skills/core/poc-validator.md`) before reporting (`bug-bounty-skills/core/report-generator.md`).
- **Standards**: [SLSA v1.0](https://slsa.dev/spec/v1.0/), [NIST SP 800-161 Rev. 1](https://csrc.nist.gov/pubs/sp/800/161/r1/upd1/final), [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/), [OWASP SCVS](https://scvs.owasp.org/), [GitHub Actions Security Hardening](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions), [CWE-427](https://cwe.mitre.org/data/definitions/427.html), [CWE-494](https://cwe.mitre.org/data/definitions/494.html), [CWE-829](https://cwe.mitre.org/data/definitions/829.html), [FIRST CVSS v4.0](https://www.first.org/cvss/v4.0/specification-document).

---
## Top-Hunter Triage Edge & Duplicate-Avoidance Matrix

| Check First (High-ROI / Low-Duplicate) | Skip or Deprioritize (Duplicate / N/A Trap) |
|---|---|
| `pull_request_target` + untrusted `head.sha` checkout or PR-title expression injection in public scoped repos | Publishing squatting packages to npm/PyPI without explicit written authorization (prohibited) |
| Unscoped private package names leaking in public JS source maps + missing `.npmrc` registry pinning (verified via read-only `404`) | Dead package names referenced only in archived docs or old blog posts |
| Unpinned third-party GitHub Actions with `permissions: write-all` on release workflows | Unreachable `npm audit` advisories in dev/test-only dependencies |
