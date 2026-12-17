---
name: payload-crafter
description: "Authorized benign canary & context-aware verification input design: minimal non-destructive probes for HTML, attribute, JS, URL, template, and API sinks to prove encoding or validation gaps safely."
---

# Benign Canary & Context-Aware Verification Input Designer

> **Filename & Scope Note**: Retained as `payload-crafter.md` for backward compatibility; this guide covers **benign, non-destructive verification canaries only** (never weaponized or obfuscated attack payloads). Use `core/web-hunter.md` and `on-demand/client-side-expert.md` for full domain methodology.

Use this skill to design **minimal, non-destructive, context-aware verification canaries** during authorized bug-bounty testing. Elite researchers never spray noisy automated payload lists — they send a single unique benign marker first, inspect how the application transforms or encodes each metacharacter in the exact sink context, and confirm the defect with zero production harm.

## 1. Scope & Benign-Only Guardrails

- **Benign canaries only**: Every test input must be completely harmless, reversible, and non-destructive. Never send data-modifying SQL statements, heavy sleep/CPU loops, persistent scripts visible to third parties, or oversized fuzz payloads.
- **Unique correlation token**: Prefix every canary with a unique benign identifier (e.g., `bb9481`) so you can locate exact reflection points across HTML, JSON, headers, logs, and browser DOM without guessing.
- **Test strictly inside owned test accounts** (`TestAccountA`, `TestAccountB`).

## 2. Two-Step Context-First Verification Method

### Step 1 — Single-Request Metacharacter Encoding Probe
Before testing any specific vulnerability class, send **one** harmless probe string containing a unique ID plus the key syntax delimiters, then inspect the **raw HTTP response** (`curl`) AND the **parsed DOM**:

```text
Benign Multi-Context Encoding Canary:
  bb9481a'b"c<d>e&f`g${7*7}{{7*7}}

What the Raw Response Tells You Immediately (Zero Guesswork!):
  - If `<d>` becomes `&lt;d&gt;` in HTML body       -> HTML entity encoding active (NOT body XSS)
  - If `"` stays unescaped inside `value="..."`      -> Attribute context breakout candidate
  - If `'` stays unescaped inside `<script>var x=''` -> JS string context breakout candidate
  - If `{{7*7}}` or `${7*7}` becomes `49` in curl    -> Server-side template evaluation confirmed!
  - If `a'b` triggers a database syntax error        -> Parameterized query missing (check SQL handling)
```

### Step 2 — Context-Specific Minimal Verification Matrix

| Confirmed Sink Context | Minimal Safe Verification Criterion | Expected Secure Encoding / Defense |
|---|---|---|
| **HTML Element Body** | Benign markup marker (`bb9481<b>ok</b>`) renders as an actual DOM element (not escaped text) AND CSP permits script context | HTML-encode `& < > " '` (`&lt;b&gt;`) + strict nonce CSP |
| **HTML Attribute (`value="..."`)** | Benign attribute marker (`bb9481" data-bb-check="1`) creates a new `data-bb-check` attribute on the DOM element | Attribute-encode quotes (`&quot;` / `&#x27;`) and always quote attributes |
| **JavaScript String Literal** | Check whether quotes, backslashes, newlines, and `</script>` are escaped inside inline script blocks | Serialize data via `JSON.stringify` into `<script type="application/json">` (never interpolate into JS source) |
| **URL / `href` / Redirect Sink** | Check whether scheme validation allows `javascript:` or untrusted external hostnames | Strictly allowlist `https://` / `http://` or relative paths starting with single `/` |
| **Server-Side Template** | Benign math expression (`{{7*7}}`) evaluates to `49` in **raw `curl` output** (not browser-only JS) | Pass user input strictly as template context variables, never concatenated into template strings |
| **SQL / Query Filter** | Compare deterministic response parity between valid baseline and benign boolean-equivalent condition (zero `SLEEP` floods or writes) | Parameterized prepared statements (`$1` / `?`) & strict allowlist for dynamic `ORDER BY` column names |
| **HTTP Header / CRLF** | Check whether `%0d%0aX-BB-Check: 1` injects a new response header line | Reject any CR (`\r`) or LF (`\n`) bytes in header values |

## 3. Local Safe Canary Response Inspector

```python
#!/usr/bin/env python3
"""Inspect raw HTTP response locally to see which syntax characters survived unencoded."""
import html
import sys
import requests

URL = sys.argv[1]
CANARY_ID = "bb9481"
PROBE = f"{CANARY_ID}a'b\"c<d>e`f"

resp = requests.get(URL, params={"q": PROBE}, headers={"X-Bug-Bounty": "researcher-handle"}, timeout=10)
body = resp.text
idx = body.find(CANARY_ID)
if idx == -1:
    print("Canary not reflected in raw response body.")
    sys.exit(0)

snippet = body[max(0, idx - 40): idx + 80]
print("HTTP", resp.status_code, "| Content-Type:", resp.headers.get("Content-Type"))
print("Raw reflection snippet:", repr(snippet))
for ch in ("'", '"', "<", ">", "`"):
    survived = (CANARY_ID in snippet) and (ch in snippet)
    escaped = html.escape(ch, quote=True) in snippet
    print(f"  char {ch!r}: raw_survived={survived} | html_escaped={escaped}")
```

## 4. Context-Aware Output Encoding & Sanitization Reference (OWASP Cheat Sheet Matrix)

Knowing the **exact required defense** for each output context lets you immediately distinguish a true encoding bug from a properly protected sink and write developer-ready remediation patches:

| Output Context | Characters Requiring Escaping / Control | Authoritative Secure Defense | Common Broken Defense (High Signal!) |
|---|---|---|---|
| **HTML Element Body** (`<div>HERE</div>`) | `&`, `<`, `>`, `"`, `'` | Context-aware template auto-escaping (React JSX, Go `html/template`, Jinja2 `autoescape=True`) | Regex stripping `<script>` only (misses `<svg>`, `<img>`, event attributes) |
| **Quoted HTML Attribute** (`value="HERE"`) | `"`, `'`, `&`, `<`, `>` | Attribute-context encoding + always wrap attributes in double quotes | Unquoted attributes (`value=HERE`) allowing whitespace attribute injection |
| **JavaScript Data Block** | Quotes, `\`, `</script>`, U+2028/U+2029 | Embed JSON inside `<script type="application/json">` with `<` escaped as `\u003c`, parse via `JSON.parse()` | Interpolating strings directly inside `<script>const x = "...";</script>` |
| **URL / `href` / Redirect** | Scheme (`javascript:`, `data:`, `vbscript:`) & untrusted hosts | Parse via `new URL()`, enforce `protocol === "https:"` (or exact single-leading-`/` relative path) | `url.startsWith("/")` without blocking `//evil.example` protocol-relative URLs! |
| **Rich Text / Markdown HTML** | Unsafe tags, event handlers, `javascript:` URLs, DOM clobbering `id`/`name` | Up-to-date `DOMPurify` (HTML profile) + `Trusted Types` + strict nonce `CSP` | Custom regex HTML sanitizer or outdated sanitizer version |
| **SQL Query Value** | Any string/number interpolation | Parameterized prepared statements (`$1` / `?`) + strict allowlist `Set` for dynamic column/sort names | Manual `replace("'", "''")` string escaping |
| **HTTP Response Header** | CR (`\r`), LF (`\n`), NUL (`\x00`) | Framework header setters rejecting control characters | Manual header string concatenation in legacy proxies/scripts |

## 5. Concrete Context-Aware Defensive Encoding Patches

```typescript
// 1. Safe Relative Redirect Validator (Blocks //untrusted.example & javascript: — CWE-601)
export function sanitizeRelativeRedirect(rawNext: string | undefined): string {
  if (!rawNext || !rawNext.startsWith("/") || rawNext.startsWith("//") || rawNext.startsWith("/\\")) {
    return "/dashboard";
  }
  return rawNext;
}

// 2. Safe JSON-in-HTML Serialization (Prevents </script> Breakout — CWE-79)
export function serializeJsonForHtmlScript(data: unknown): string {
  return JSON.stringify(data).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026");
}
```

```python
# 3. Safe Dynamic SQL Sort Column Allowlist (Prevents CWE-89 in ORDER BY clauses)
ALLOWED_SORT_COLUMNS = {"created_at": "created_at", "amount": "amount_cents", "status": "status"}
ALLOWED_DIRECTIONS = {"asc": "ASC", "desc": "DESC"}

def build_safe_order_clause(col: str, direction: str) -> str:
    safe_col = ALLOWED_SORT_COLUMNS.get(col.lower(), "created_at")
    safe_dir = ALLOWED_DIRECTIONS.get(direction.lower(), "DESC")
    return f"ORDER BY {safe_col} {safe_dir}"
```

## 6. Auto-Reject Informative Filter

Do **NOT** report:
- Unencoded special characters inside an `application/json` response served with `X-Content-Type-Options: nosniff` (JSON responses do not execute HTML/JS in modern browsers!).
- Self-only reflections requiring the user to edit their own local session or paste code into DevTools.
- Reflected text blocked completely by strict nonce-based `CSP` + `Trusted Types` (do not claim XSS when execution is impossible).
- Harmless literal HTML characters inside plain-text (`text/plain`) or downloadable attachment (`Content-Disposition: attachment`) responses.

## 7. Formal Standards Mapping & Mandatory Verification Handoff

- **Standards**: `OWASP XSS Prevention Cheat Sheet`, `OWASP SQL Injection Prevention Cheat Sheet`, `OWASP WSTG-INPV-01/02/05`, `OWASP ASVS v4.0 Section 5.3 (Output Encoding)`, `CWE-79` (XSS), `CWE-89` (SQLi), `CWE-94` (Code/Template Injection), `CWE-113` (HTTP Header/CRLF), `CWE-601` (Open Redirect), `Bugcrowd VRT`, `CVSS v4.0`.
- **Mandatory Handoff**: Confirm every verified encoding/validation gap in a clean session via `bug-bounty-skills/core/poc-validator.md` (`fp-check`), then document the exact benign canary, raw HTTP response, and context-appropriate encoding fix in `bug-bounty-skills/core/report-generator.md`.

## 8. Worked Benign Canary Walkthrough: Eliminating False Positives in 60 Seconds

1. **Step 1 — Send Single Benign Probe**: Submit `bb9481a'b"c<d>e{{7*7}}` into an owned test profile field or search query.
2. **Step 2 — Inspect Raw HTTP First (`curl`, NOT Browser DevTools!)**:
   - DevTools Elements tab automatically normalizes and decodes entities, which frequently tricks researchers into misreading encoded text as live HTML or client-side template math as SSTI.
   - Always inspect the raw HTTP bytes + `Content-Type` + `X-Content-Type-Options` + `Content-Security-Policy` headers first.
3. **Step 3 — Branch Strictly on Observed Encoding**:
   - Raw response shows `&lt;d&gt;` in HTML body -> properly encoded; stop immediately (zero wasted fuzzing!).
   - Raw response shows `49` instead of `{{7*7}}` -> server-side template evaluation confirmed; hand off to `on-demand/ssti-advanced.md`.
   - Raw response shows unescaped `"` inside `<input value="bb9481a'b"c...">` AND no strict nonce CSP -> confirm clean attribute breakout in Playwright on owned session, then pass through `core/poc-validator.md` (`fp-check`).

## 9. Multi-Context Canary Reference Quick-Card

| Goal | Harmless Verification Marker | What Confirms a Genuine Defect |
|---|---|---|
| **Locate all reflection points** | `bb9481` | Appears in HTML, inline JS, JSON, response header, or async email/PDF export |
| **Test HTML vs. Attribute escaping** | `bb9481" data-bb="1` / `bb9481<b>ok</b>` | Creates real DOM attribute or element in browser without breaking page |
| **Test Server-Side Template Eval** | `{{7*7}}` / `${7*7}` | Raw `curl` response contains `49` |
| **Test CRLF / Header Splitting** | `bb9481%0d%0aX-BB-Test:%201` | New `X-BB-Test: 1` response header line appears in `curl -I` |
| **Test Relative Redirect Validation** | `//example.org` | `Location:` header reflects untrusted external host |

## Output Format

- Report bounded scope & ROE authority, exact affected component/version, redacted read-only or benign verification evidence (with expected vs. observed results), root-cause CWE/standard mapping, concrete remediation diff, and `fp-check` verification status.

## Behavioral Rules & Authoritative References

1. **Guardrails first, non-destructive default.** Confirm written authorization before any check and never mutate production state during read-only audits.
2. **Redact all secrets & PII.** Replace tokens, cookies, and private identifiers with `<REDACTED>` before saving evidence.
3. **Mandatory `fp-check` handoff.** Validate every candidate finding via `bug-bounty-skills/core/poc-validator.md` before drafting with `bug-bounty-skills/core/report-generator.md`.
4. **Authoritative References**: [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html), [OWASP SQLi Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html), [OWASP ASVS v4.0](https://owasp.org/www-project-application-security-verification-standard/), [CWE-79](https://cwe.mitre.org/data/definitions/79.html), [CWE-89](https://cwe.mitre.org/data/definitions/89.html).

---
## Worked Example & Executable Offline Fixture

### Cross-Guide Ownership Boundary
- Use **`on-demand/payload-crafter.md`** exclusively for **minimal benign verification canaries** and local response-encoding inspection. Hand off full web/DOM auditing to `core/web-hunter.md` and `on-demand/client-side-expert.md`.

### Worked Redacted Example (Multi-Context Benign Canary Inspection)
- **Observation:** Submitted harmless sentinel `bb7310'"<>\` to an owned profile bio field; local response inspector confirmed `<` and `>` were encoded inside HTML body (`&lt;`/`&gt;`) while `"` remained unencoded inside an inline `data-title="..."` attribute -> passed to `core/poc-validator.md` with zero script execution needed.

### Executable Offline Context-Encoding Canary Inspector (Self-Tested)
```python
def inspect_canary_encoding(response_body: str, sentinel: str) -> dict[str, bool]:
    return {
        "raw_double_quote_unencoded": f'{sentinel}"' in response_body,
        "raw_angle_bracket_unencoded": f"{sentinel}<" in response_body,
        "properly_html_escaped": f"{sentinel}&quot;&lt;" in response_body,
    }

res = inspect_canary_encoding('<div title="bb7310&quot;&lt;"></div>', "bb7310")
assert res["properly_html_escaped"] is True and res["raw_double_quote_unencoded"] is False
```
