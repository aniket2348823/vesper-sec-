---
name: burp-and-har-analyzer
description: "Offline HTTP traffic & proxy log analysis modeled on Trail of Bits burpsuite-project-parser: parse exported Burp XML, browser HAR files, OpenAPI specs, and JS bundles to map endpoints, auth boundaries, hidden parameters, and BOLA/BOPLA candidates."
---

# Offline Burp Suite XML, HAR & HTTP History Analyzer

Use this skill whenever live `burp` MCP is disabled or when analyzing exported browser HAR captures, Burp Suite XML items, OpenAPI specs, or captured SPA traffic locally. Offline traffic analysis sends **zero requests to the target**, avoids rate-limit friction, and surfaces authorization matrices, hidden JSON fields, and shadow APIs that manual browsing misses.

## 1. Scope, Privacy & Redaction Guardrails

- **Filter every capture strictly by in-scope hostname allowlist** before building inventories — browser HAR files routinely include analytics, SSO providers, CDNs, payment widgets, and unrelated browser tabs.
- **Never paste raw `Cookie`, `Authorization`, `Set-Cookie`, CSRF tokens, or real user PII** into notes, prompts, or bug reports. Redact credentials deterministically (`<TOKEN_A_REDACTED>`, `<TOKEN_B_REDACTED>`) before exporting evidence.
- **Keep Account A and Account B captures separate** (`capture-user-a.har`, `capture-user-b.har`) so cross-account endpoint and object-ID comparisons remain unambiguous.

## 2. Structured Traffic Analysis Workflow

1. **Scope Filtering & Endpoint Deduplication**: Normalize paths (collapse UUIDs/numeric IDs to `{uuid}` / `{id}`), group by `(method, host, normalized_path)`, and record observed status codes, auth headers, and content types.
2. **Auth-Surface Matrix Extraction**: Separate endpoints into four buckets:
   - Unauthenticated public endpoints
   - Cookie-authenticated endpoints (check `SameSite`, `Origin`, anti-CSRF headers)
   - Bearer/JWT-authenticated API endpoints (prime BOLA/BFLA candidates)
   - Admin/org-management or legacy-versioned (`/api/v1/`, `/internal/`) endpoints
3. **Excessive Data Exposure & Mass-Assignment (BOPLA) Diffing**: Compare all JSON keys returned in `GET` responses against keys submitted in `POST`/`PUT`/`PATCH` bodies — fields like `role`, `isAdmin`, `orgId`, `planTier`, `verified`, `balance`, or `permissions` returned by `GET` are top candidates to test for server-side writable-property enforcement.
4. **Redirect, Callback & Fetcher Discovery**: Extract every parameter whose name or value contains URLs, domains, file paths, or callback references (`redirect_uri`, `next`, `returnTo`, `webhook`, `url`, `avatarUrl`, `exportUrl`, `file`).
5. **Cross-Account Object ID Catalog**: Extract all numeric IDs, UUIDs, base64 Relay Global IDs (`GraphQL`), and signed download tokens seen in `User A`'s capture for safe differential authorization testing using `User B`'s session (`core/api-security.md`).

## 3. Complete Offline Python HAR Analyzer

```python
#!/usr/bin/env python3
"""Offline HAR endpoint, auth-boundary, parameter, and JSON-field analyzer."""
import json
import pathlib
import re
import sys
from collections import defaultdict
from urllib.parse import parse_qs, urlparse

IN_SCOPE_SUFFIX = sys.argv[2] if len(sys.argv) > 2 else ".example.com"
HAR_PATH = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "capture.har")

UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
NUM_RE = re.compile(r"(?<=/)\d+(?=/|$)")
SENSITIVE_KEYS = re.compile(r"(role|admin|org|tenant|permission|balance|credit|price|discount|verified|secret|token|password|ssn|card|url|redirect|webhook|callback)", re.I)

def normalize_path(p: str) -> str:
    p = UUID_RE.sub("{uuid}", p)
    return NUM_RE.sub("{id}", p)

har = json.loads(HAR_PATH.read_text(encoding="utf-8"))
summary = defaultdict(lambda: {"statuses": set(), "auth": set(), "query_params": set(), "json_keys": set(), "flagged_keys": set(), "samples": 0})

for entry in har.get("log", {}).get("entries", []):
    req = entry.get("request", {})
    res = entry.get("response", {})
    url = urlparse(req.get("url", ""))
    if not url.hostname or not url.hostname.endswith(IN_SCOPE_SUFFIX):
        continue

    key = (req.get("method", "GET"), url.hostname, normalize_path(url.path))
    rec = summary[key]
    rec["samples"] += 1
    rec["statuses"].add(res.get("status"))
    for h in req.get("headers", []):
        hn = h.get("name", "").lower()
        if hn in ("authorization", "cookie", "x-api-key", "x-csrf-token", "x-xsrf-token"):
            rec["auth"].add(hn)
    for qp in parse_qs(url.query).keys():
        rec["query_params"].add(qp)
        if SENSITIVE_KEYS.search(qp):
            rec["flagged_keys"].add(f"q:{qp}")

    # Inspect request/response JSON key names only (never print values/secrets)
    for blob in (req.get("postData", {}).get("text", ""), res.get("content", {}).get("text", "")):
        if blob and blob.lstrip().startswith("{"):
            try:
                obj = json.loads(blob)
                if isinstance(obj, dict):
                    for k in obj.keys():
                        rec["json_keys"].add(k)
                        if SENSITIVE_KEYS.search(k):
                            rec["flagged_keys"].add(f"json:{k}")
            except Exception:
                pass

for (method, host, npath), rec in sorted(summary.items()):
    print(f"{method:6} https://{host}{npath} | n={rec['samples']} | status={sorted(rec['statuses'])} | auth={sorted(rec['auth'])}")
    if rec["flagged_keys"]:
        print(f"       flagged_keys={sorted(rec['flagged_keys'])[:12]}")
```

## 4. Offline Burp Suite XML Export Parser

When exporting items via Burp Suite (**Proxy -> HTTP History -> Save items** as XML, base64-encoded):

```python
#!/usr/bin/env python3
"""Parse Burp Suite XML export locally to map in-scope endpoints and suspicious headers/params."""
import base64
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

tree = ET.parse("burp-export.xml")
seen = set()
for item in tree.findall(".//item"):
    url_text = item.findtext("url", "")
    method = item.findtext("method", "GET")
    status = item.findtext("status", "?")
    parsed = urlparse(url_text)
    sig = (method, parsed.netloc, parsed.path, status)
    if sig in seen:
        continue
    seen.add(sig)
    req_el = item.find("request")
    raw_req = ""
    if req_el is not None and req_el.text:
        raw_req = base64.b64decode(req_el.text).decode("latin-1", errors="ignore") if req_el.attrib.get("base64") == "true" else req_el.text
    has_auth = "Authorization:" in raw_req or "Cookie:" in raw_req
    print(f"{method:6} {status:3} https://{parsed.netloc}{parsed.path} | auth={has_auth}")
```

## 5. High-Signal Traffic Pattern Routing Matrix

| Traffic Signal Found Offline | Why It Matters | Load Next Skill |
|---|---|---|
| `{id}` / `{uuid}` / `org_id` in path or body on authenticated endpoints | High-ROI horizontal/vertical BOLA & BFLA candidates | `core/api-security.md` |
| Extra JSON keys in `GET` absent from UI (`role`, `isAdmin`, `internalNotes`) | Excessive data exposure & writable mass-assignment candidates | `core/api-security.md` |
| Cookie-only state-changing `POST`/`PUT`/`DELETE` with no CSRF token | Check `SameSite` cookie flags & `Origin` enforcement | `core/web-hunter.md` |
| `redirect_uri`, `state`, `code_challenge`, `SAMLResponse`, `id_token` | OAuth 2.0/OIDC/SAML validation review | `on-demand/oauth-sso-expert.md` |
| `webhook_url`, `export_url`, `avatar_url`, `pdf_source` | Server-side URL fetcher / SSRF impact review | `core/ssrf-hunter.md` |
| `X-Cache: HIT`, `CF-Cache-Status: HIT`, `Age:` on dynamic/user endpoints | Web cache poisoning or cache deception candidates | `on-demand/cache-attack.md` |
| Mixed `/api/v1/` alongside `/api/v3/` or undocumented `/internal/` paths | Deprecated version auth-drift / shadow APIs | `core/recon-advisor.md` & `core/api-security.md` |

## 6. Auto-Reject Informative Filter

Do **NOT** report raw proxy/HAR observations without proving a security boundary violation:
- Third-party analytics, CDN, or out-of-scope SaaS traffic captured accidentally in the HAR.
- Public static assets, non-sensitive caching headers, or standard `OPTIONS` CORS preflights.
- Unverified presence of sensitive-sounding parameter names (`role`, `admin`) unless confirmed accepted and persisted by the backend.

## 7. Two-Account HAR Differential BOLA & Hidden-Endpoint Finder

Capturing two separate sessions (`user-a-admin.har` and `user-b-member.har`) while walking the exact same UI flows lets you compute every privileged or cross-tenant endpoint **completely offline** before sending a single verification request:

```python
#!/usr/bin/env python3
"""Diff Admin/User-A HAR against User-B HAR to locate privileged BFLA & cross-tenant BOLA targets."""
import json
import pathlib
import re
from urllib.parse import urlparse

UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
NUM_RE = re.compile(r"(?<=/)\d+(?=/|$)")

def load_routes(har_path: str, host_suffix: str):
    data = json.loads(pathlib.Path(har_path).read_text(encoding="utf-8"))
    routes = {}
    for e in data.get("log", {}).get("entries", []):
        req, res = e.get("request", {}), e.get("response", {})
        u = urlparse(req.get("url", ""))
        if not u.hostname or not u.hostname.endswith(host_suffix):
            continue
        norm = NUM_RE.sub("{id}", UUID_RE.sub("{uuid}", u.path))
        key = (req.get("method", "GET"), u.hostname, norm)
        routes.setdefault(key, set()).add(res.get("status"))
    return routes

admin_routes = load_routes("user-a-admin.har", ".example.com")
member_routes = load_routes("user-b-member.har", ".example.com")

print("=== ADMIN-ONLY ROUTES (PRIME BFLA CANDIDATES) ===")
for k in sorted(set(admin_routes) - set(member_routes)):
    print(f"  {k[0]:6} https://{k[1]}{k[2]} | admin_status={sorted(admin_routes[k])}")

print("\n=== SHARED PARAMETERIZED ROUTES (PRIME BOLA/IDOR CANDIDATES) ===")
for k in sorted(set(admin_routes) & set(member_routes)):
    if "{id}" in k[2] or "{uuid}" in k[2]:
        print(f"  {k[0]:6} https://{k[1]}{k[2]}")
```

## 8. OpenAPI Spec vs. Captured Traffic Shadow-API Differ

Programs frequently forget to apply new authentication middleware or rate limits to undocumented routes still invoked by legacy frontend bundles or mobile clients. Compare the published `openapi.json` against your captured HAR routes:

```python
#!/usr/bin/env python3
"""Flag captured in-scope API paths missing from the target's published OpenAPI specification."""
import json
import pathlib
import re
from urllib.parse import urlparse

spec = json.loads(pathlib.Path("openapi.json").read_text(encoding="utf-8"))
documented = set()
for p, methods in spec.get("paths", {}).items():
    norm_p = re.sub(r"\{[^}]+\}", "{param}", p)
    for m in methods.keys():
        if m.lower() in ("get", "post", "put", "patch", "delete"):
            documented.add((m.upper(), norm_p))

har = json.loads(pathlib.Path("capture.har").read_text(encoding="utf-8"))
undocumented = set()
for e in har.get("log", {}).get("entries", []):
    req = e.get("request", {})
    u = urlparse(req.get("url", ""))
    if not u.path.startswith("/api/"):
        continue
    norm = re.sub(r"(?<=/)\d+(?=/|$)", "{param}", u.path)
    norm = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "{param}", norm, flags=re.I)
    sig = (req.get("method", "GET").upper(), norm)
    if sig not in documented:
        undocumented.add(sig)

print(f"Undocumented shadow API candidates: {len(undocumented)}")
for m, p in sorted(undocumented)[:30]:
    print(f"  {m:6} {p}")
```

## 9. Common Offline Traffic Pitfalls & Analyst Checklist

| Pitfall During HAR / Burp Analysis | Why It Causes False Positives | Correct Analytical Standard |
|---|---|---|
| **Treating `200 OK` JSON envelope as success** | Many GraphQL and legacy REST APIs return `HTTP 200` with `{"errors":[{"code":"FORBIDDEN"}]}` | Always inspect both HTTP status AND response payload/byte-length delta |
| **Ignoring `Set-Cookie` domain & `SameSite` flags** | A cookie scoped to `Domain=.example.com` dramatically expands subdomain-takeover & XSS blast radius | Record `Domain`, `Path`, `HttpOnly`, `Secure`, and `SameSite` on every session cookie |
| **Missing multi-step state tokens** | Replaying Step 3 without checking how Step 1 minted a nonce/CSRF token looks like auth failure | Trace token provenance chronologically across the captured waterfall |
| **Leaking live credentials in shared artifacts** | Raw HAR files embed `Cookie`, `Authorization`, and `Set-Cookie` headers verbatim | Run automated redaction (`on-demand/post-exploitation.md`) before saving or attaching excerpts |

## 10. Formal Standards Mapping & Mandatory Verification Handoff

- **Standards**: `OWASP WSTG-INFO-05` (Review Webpage Content & Traffic for Leakage), `OWASP API1:2023` (`CWE-639` BOLA), `OWASP API3:2023` (`CWE-915` BOPLA), `OWASP API9:2023` (`CWE-1059` Improper Inventory / Shadow APIs), `OWASP ASVS v4.0`, `OWASP Logging Cheat Sheet` (Credential Redaction), `Bugcrowd VRT`, `CVSS v4.0`.
- **Mandatory Handoff**: Offline traffic analysis produces **high-precision leads, not final findings**. Test surviving hypotheses safely on owned test accounts using the routed domain skill, confirm via `bug-bounty-skills/core/poc-validator.md` (`fp-check`), and draft disclosures with `bug-bounty-skills/core/report-generator.md`.

## 11. Real-World Worked Case Study: Offline HAR Audit -> Verified Multi-Tenant BOLA

1. **Capture Setup**: Walk the billing and export UI once as `Org A Admin` (`org-a.har`) and once as `Org B Member` (`org-b.har`).
2. **Offline Signal Detected**: Running the differential HAR script flags `GET /api/v1/exports/{uuid}/download` appearing in `org-a.har` (triggered by a legacy "Download CSV" button) while missing from the published `openapi.json` (`v2` only).
3. **Key Field Inspection**: The `org-a.har` response JSON also exposes `internal_export_token` and `created_by_email` fields not displayed in the UI.
4. **Targeted Live Verification (Single Request)**: Replay the single owned test export URL from `Org A` using `Org B`'s bearer token -> if `200 OK` returns `Org A`'s test CSV, promote to `core/poc-validator.md` (`fp-check`). If `403`/`404`, record as verified secure and move to the next high-signal lead.

## Output Format

- Report bounded scope & ROE authority, exact affected component/version, redacted read-only or benign verification evidence (with expected vs. observed results), root-cause CWE/standard mapping, concrete remediation diff, and `fp-check` verification status.

## Behavioral Rules & Authoritative References

1. **Guardrails first, non-destructive default.** Confirm written authorization before any check and never mutate production state during read-only audits.
2. **Redact all secrets & PII.** Replace tokens, cookies, and private identifiers with `<REDACTED>` before saving evidence.
3. **Mandatory `fp-check` handoff.** Validate every candidate finding via `bug-bounty-skills/core/poc-validator.md` before drafting with `bug-bounty-skills/core/report-generator.md`.
4. **Authoritative References**: [Trail of Bits Security Skills](https://github.com/trailofbits/skills), [OWASP WSTG-INFO-05](https://owasp.org/www-project-web-security-testing-guide/), [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/), [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html), [CWE-639](https://cwe.mitre.org/data/definitions/639.html).

---
## Worked Example & Executable Offline Fixture

### Worked Redacted Example (HAR Auth-Matrix BOLA Triage)
- **Input:** Exported `OrgA` browser HAR (`148` requests) and `OrgB` HAR (`112` requests).
- **Offline Analysis:** Normalized numeric/UUID path segments to `/{id}`, redacted all `Authorization`/`Cookie` headers, and flagged `GET /api/v2/reports/{id}` as present in `OrgA`'s traffic with sequential IDs — prioritized immediately for controlled two-account testing via `core/api-security.md`.

### Executable Offline HAR Endpoint Normalizer & Secret Redactor (Self-Tested)
```python
import re

UUID_RE = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
INT_RE = re.compile(r"/\d+(?=/|$)")

def normalize_path(path_str: str) -> str:
    return INT_RE.sub("/{id}", UUID_RE.sub("/{uuid}", path_str))

def redact_headers(headers: list[dict]) -> list[dict]:
    sensitive = {"authorization", "cookie", "set-cookie", "x-api-key"}
    return [{"name": h["name"], "value": "<REDACTED>" if h["name"].lower() in sensitive else h["value"]} for h in headers]

assert normalize_path("/api/v2/orgs/550e8400-e29b-41d4-a716-446655440000/invoices/42") == "/api/v2/orgs/{uuid}/invoices/{id}"
assert redact_headers([{"name": "Authorization", "value": "Bearer secret"}, {"name": "Accept", "value": "application/json"}])[0]["value"] == "<REDACTED>"
```
