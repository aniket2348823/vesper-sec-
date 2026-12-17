---
name: waf-bypass
description: "Authorized edge-proxy, WAF, and parser-differential auditing: Content-Type mismatches, HTTP parameter pollution, Unicode normalization, monitor-vs-block triage, and origin-layer remediation."
---

# Edge-Proxy, WAF & Parser-Differential Auditor

> **Scope Ownership Note**: Use `on-demand/waf-bypass.md` for edge-WAF vs. origin parser differentials (`Content-Type`, HPP, Unicode NFKC); use `on-demand/http-smuggling.md` for HTTP request-framing (`CL`/`TE`/HTTP2) consistency.

Use this skill when auditing applications deployed behind Web Application Firewalls (Cloudflare, AWS WAF, Akamai, Fastly, ModSecurity) or multi-tier reverse proxies. The security goal is **NOT** to treat a WAF as a primary security boundary, but to identify **parser disagreements between the edge filter and the origin application** and verify whether the origin itself validates and encodes input safely.

## 1. Scope & Non-Destructive Guardrails

- Confirm the target and edge infrastructure are explicitly in scope and respect program rate caps (`<= 4 req/sec`) — triggering repeated WAF IP blocks degrades testing accuracy and can violate automated-probing rules.
- **Stop at proving the underlying origin defect**: A WAF rule gap with **zero underlying application vulnerability** (e.g., origin properly parameterizes SQL queries or HTML-encodes output) is a **FALSE POSITIVE / Informative**! Always verify that the origin actually mishandles the input.
- Never run high-volume fuzzing floods or DoS probes against edge WAFs.

## 2. Core Parser-Differential Audit Surfaces

Modern research (including WAFFLED / HTTP parser-differential studies) demonstrates that edge WAFs and backend frameworks frequently parse the exact same HTTP request differently:

| Differential Class | Edge Proxy / WAF Assumption | Origin Framework Reality | Defensive Verification Question |
|---|---|---|---|
| **Content-Type Disagreement** | Inspects body only when `Content-Type: application/json` or `x-www-form-urlencoded` | Origin framework accepts alternate encodings (`text/plain`, `multipart/form-data`, `application/json; charset=utf-16`, or missing `Content-Type`) | Does the origin strictly reject unsupported `Content-Type` and `charset` values with `415 Unsupported Media Type`? |
| **HTTP Parameter Pollution (HPP)** | Inspects only the first or concatenated occurrence of `?id=1&id=2` | Backend framework selects the last occurrence (PHP/Express), first (JSP), or joins into an array (Node/ASP.NET) | Does the origin reject duplicate keys or validate every element uniformly? |
| **Unicode & Charset Normalization** | Matches ASCII literals only (`<`, `'`, `../`) | Downstream database/framework applies NFKC/NFKD Unicode folding or best-fit charset conversion | Does the origin normalize to canonical UTF-8 *before* validation and use parameterized/encoded sinks? |
| **Body Size & Inspection Limits** | Cloud WAFs commonly inspect only the first `8 KB`–`128 KB` of request bodies | Origin API accepts multi-megabyte JSON/multipart bodies beyond the WAF inspection window | Does the origin enforce strict request body size caps and full schema validation independently? |
| **Path Normalization Mismatch** | Rule scoped to `/admin/*` or `/api/v1/export` | Origin treats `/Admin/`, `/api/v1/./export`, or `/api/v1/export;foo` identically | Are access-control checks enforced inside origin routing middleware rather than edge URL regexes? |
| **Monitor vs. Block Mode** | WAF logs the rule match in `Count`/`Log`/`Simulation` mode without blocking | Request reaches origin cleanly | Distinguish whether a `200 OK` indicates an origin bug vs. an intentional WAF log-only rule |

## 3. Safe Read-Only Content-Type & Path Normalization Verification

```bash
# 1. Baseline check: confirm how origin responds to valid JSON vs unsupported Content-Type
curl -sSI -X POST -H "Content-Type: text/plain" -H "X-Bug-Bounty: <handle>" \
  -d '{"test":"canary"}' https://api.example.com/api/v2/health | \
  grep -iE '^(http/|content-type:|server:|cf-ray:|x-cache)'

# 2. Check whether origin strictly rejects duplicate query parameters or enforces canonical routing
curl -sS -o /dev/null -w "HTTP %{http_code} size=%{size_download}\n" \
  -H "X-Bug-Bounty: <handle>" "https://api.example.com/api/v2/items?id=1&id=2"
```

## 4. Defense-in-Depth Origin Remediation (Never Rely on a WAF Alone)

A WAF is a secondary virtual-patching layer — true remediation must live in the origin application:

```typescript
// Strict origin Content-Type & charset enforcement middleware (Express / Node)
export function requireStrictJson(req: Request, res: Response, next: NextFunction) {
  const ct = (req.headers["content-type"] || "").toLowerCase().trim();
  if (ct !== "application/json" && ct !== "application/json; charset=utf-8") {
    return res.status(415).json({ error: "Content-Type must be application/json (UTF-8)" });
  }
  return next();
}
```

- Enforce parameterized SQL/ORM queries, context-aware output encoding (`React`/auto-escaping/`DOMPurify`), and server-side RBAC inside the origin application so **no parser differential can create a vulnerability even if the WAF is completely absent**.
- Restrict accepted `Content-Type`, `charset` (UTF-8 only), and request body size limits strictly at both the edge proxy and origin server.

## 5. Multi-Tier Edge & Origin Architecture Consistency Checklist

When reviewing systems sitting behind a CDN, API Gateway, Load Balancer, and Backend Framework, inspect these **six canonicalization boundaries** where edge rules and origin parsers frequently diverge:

| Architecture Layer | Parsing Behavior to Audit | Concrete Defensive Expectation |
|---|---|---|
| **Reverse Proxy Path Decoding** | Does the edge normalize `%2e%2e`, double-encoded slashes (`%252f`), semicolons (`/admin;v=1`), or uppercase paths (`/Admin`) differently than the origin router? | Enforce RBAC inside origin application middleware after final route resolution — never rely on edge path regexes for authorization |
| **JSON & Multipart Boundary Handling** | Does the WAF stop parsing after duplicate JSON keys (`{"role":"user","role":"admin"}`) or malformed multipart `filename` attributes while the backend accepts the last key? | Enforce strict RFC 8259 JSON parsing (reject duplicate keys) and single-pass schema validation (`Zod`/`Pydantic`/`Joi`) at the origin |
| **Charset & Unicode Canonicalization** | Does the backend decode `charset=ibm037`, `utf-16`, or apply NFKC Unicode normalization *after* edge inspection? | Reject any charset other than `UTF-8` at both edge and origin; normalize to NFC/NFKC *before* origin allowlist validation |
| **Transfer Encoding & Compression** | Does the edge skip inspecting compressed request bodies (`Content-Encoding: gzip` / `br`) or chunked streams accepted by the origin? | Disable unexpected client request compression on APIs or decompress & validate strictly at the origin schema layer |
| **Direct-to-Origin Bypass Check** | Is the origin server IP directly reachable on `80`/`443` bypassing CDN TLS termination and edge controls? | Restrict origin security groups / firewall rules strictly to CDN edge CIDR ranges + Mutual TLS (mTLS) Origin Pull |
| **GraphQL & Nested Serialization** | Does the WAF only inspect top-level query params while the origin executes nested GraphQL variables or Base64-wrapped JSON fields? | Validate every decoded field against strict server-side type and authorization checks inside each resolver |

## 6. Defensive Origin Validation & Unicode Normalization Pattern

```python
# Strict Origin Normalization & Duplicate-Key Rejection (Prevents CWE-436 Parser Differentials)
import json
import unicodedata

def parse_strict_json_object(raw_bytes: bytes, max_bytes: int = 65536) -> dict:
    if len(raw_bytes) > max_bytes:
        raise ValueError("Payload exceeds strict origin size cap")
    text = unicodedata.normalize("NFC", raw_bytes.decode("utf-8"))

    def reject_duplicate_keys(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"Duplicate JSON key rejected: {k}")
            obj[k] = v
        return obj

    data = json.loads(text, object_pairs_hook=reject_duplicate_keys)
    if not isinstance(data, dict):
        raise ValueError("Expected top-level JSON object")
    return data
```

```nginx
# Defensive Origin Nginx Hardening: Enforce mTLS from CDN Edge & Cap Request Sizes
server {
    listen 443 ssl http2;
    client_max_body_size 1m;
    ssl_verify_client on;
    ssl_client_certificate /etc/nginx/certs/cdn-origin-pull-ca.pem;
    # Reject unexpected Content-Encoding on JSON API endpoints
    if ($http_content_encoding != "") { return 415; }
}
```

## 7. Auto-Reject Informative Filter

Do **NOT** submit:
- **"WAF bypass" with zero underlying application vulnerability** (sending a benign request past Cloudflare to an endpoint that safely encodes/parameterizes input has zero security impact).
- Direct-to-origin IP discovery by itself unless bypassing the CDN/WAF exposes an actual vulnerability or unauthenticated internal admin surface.
- WAF rule-tuning suggestions or rules intentionally running in monitoring/count mode.

## 8. Formal Standards Mapping & Mandatory Verification Handoff

- **Standards**: `RFC 9110` (HTTP Semantics), `RFC 9112` (HTTP/1.1 Message Syntax), `RFC 8259` (JSON Parsing), `OWASP ASVS v4.0 Section 5 (Validation & Sanitization)`, `OWASP API8:2023`, `CWE-436` (Interpretation Conflict / Parser Differential), `CWE-20` (Improper Input Validation), `Bugcrowd VRT`, `CVSS v4.0`.
- **Mandatory Handoff**: Always prove the **underlying origin vulnerability** cleanly via `bug-bounty-skills/core/poc-validator.md` (`fp-check`), then document both the parser differential and origin-layer root-cause remediation in `bug-bounty-skills/core/report-generator.md`.

## 9. Worked Parser-Differential Case Study: JSON Duplicate-Key & Content-Type Drift

1. **Architecture Context**: An in-scope REST API sits behind a cloud WAF enforcing strict JSON schema rules on `POST /api/v2/profile/update` whenever `Content-Type: application/json` is present.
2. **Defensive Audit Observations**:
   - Sending `Content-Type: application/json; charset=utf-8` with an injected `role` field is blocked at the edge (`403 WAF`).
   - Sending `Content-Type: text/plain` or `application/json; charset=UTF-16` reaches the origin framework, which still parses the body into an object.
3. **Crucial Origin-Impact Gate (Preventing False Positives!)**:
   - Inspect whether the **origin server itself** ignores or persists the extra `role` field by fetching `GET /api/v2/profile` on your owned test account.
   - If the origin uses a strict DTO allowlist (`Zod .strict()`) and ignores `role`, **there is NO security vulnerability** — do NOT submit a "WAF bypass" report!
   - If the origin persists `role` (confirming `CWE-915` Mass Assignment / BOPLA + `CWE-436` Parser Differential), report the **origin BOPLA flaw** as primary root cause and include the edge-origin `Content-Type` mismatch as secondary context so both layers are fixed properly.

## 10. Quick Edge-vs-Origin Hardening Audit Checklist
- [ ] Origin enforces strict `Content-Type` allowlist (`415 Unsupported Media Type` on mismatch).
- [ ] Origin rejects non-UTF-8 charsets, duplicate JSON keys, and duplicate query parameters cleanly.
- [ ] Origin firewall/mTLS blocks direct-to-origin HTTP access bypassing the CDN edge.
- [ ] Origin performs full authorization, parameterization, and output encoding independently of WAF rules.

### Edge-Origin Telemetry Correlation Checklist
When validating whether an edge WAF rule masked or allowed a request, always capture both the **edge response headers** (`CF-Ray`, `X-Amz-Cf-Id`, `Server`) and the **origin application behavior** on your owned test account so engineering can verify whether the fix belongs in origin middleware, edge WAF policy, or both.

## Output Format

- Report bounded scope & ROE authority, exact affected component/version, redacted read-only or benign verification evidence (with expected vs. observed results), root-cause CWE/standard mapping, concrete remediation diff, and `fp-check` verification status.

## Behavioral Rules & Authoritative References

1. **Guardrails first, non-destructive default.** Confirm written authorization before any check and never mutate production state during read-only audits.
2. **Redact all secrets & PII.** Replace tokens, cookies, and private identifiers with `<REDACTED>` before saving evidence.
3. **Mandatory `fp-check` handoff.** Validate every candidate finding via `bug-bounty-skills/core/poc-validator.md` before drafting with `bug-bounty-skills/core/report-generator.md`.
4. **Authoritative References**: [RFC 9110 (HTTP Semantics)](https://datatracker.ietf.org/doc/html/rfc9110), [RFC 9112 (HTTP/1.1)](https://datatracker.ietf.org/doc/html/rfc9112), [RFC 8259 (JSON)](https://datatracker.ietf.org/doc/html/rfc8259), [OWASP ASVS v4.0](https://owasp.org/www-project-application-security-verification-standard/), [CWE-436](https://cwe.mitre.org/data/definitions/436.html).

---
## Worked Example & Executable Offline Fixture

### Cross-Guide Ownership Boundary
- Use **`on-demand/waf-bypass.md`** for edge-proxy vs. origin parser differentials (HPP, `Content-Type` charset/JSON-vs-form confusion, Unicode NFKC normalization, monitor-vs-block posture).
- Use **`on-demand/http-smuggling.md`** for HTTP/1.1 & HTTP/2 `Content-Length`/`Transfer-Encoding` framing desynchronization.

### Worked Redacted Example (Edge vs. Origin HPP Normalization Gap)
- **Observation:** Edge rule inspected only the first `role` query parameter (`?role=viewer&role=admin`) while the origin Express backend read `req.query.role.at(-1)`. Proven on owned `TestAccountA` with a benign parameter differential and fixed at the origin layer (reject duplicate keys + enforce server-side RBAC).

### Executable Offline HPP & Unicode NFKC Differential Detector (Self-Tested)
```python
import unicodedata
from urllib.parse import parse_qsl

def detect_parser_differentials(query: str, raw_input: str) -> list[str]:
    issues = []
    keys = [k for k, _ in parse_qsl(query, keep_blank_values=True)]
    if len(keys) != len(set(keys)):
        issues.append("duplicate-query-parameter-hpp")
    if unicodedata.normalize("NFKC", raw_input) != raw_input:
        issues.append("unicode-nfkc-normalization-drift")
    return issues

assert detect_parser_differentials("role=user&role=admin", "normal") == ["duplicate-query-parameter-hpp"]
assert detect_parser_differentials("role=user", "\uff1cscript\uff1e") == ["unicode-nfkc-normalization-drift"]
assert detect_parser_differentials("role=user", "hello") == []
```
