---
name: ssti-advanced
description: "Authorized Server-Side Template Injection (SSTI) auditing across modern template engines: benign arithmetic-canary fingerprinting, raw-HTTP client-vs-server false-positive checks, and safe template-variable remediation."
---

# Server-Side Template Injection (SSTI) Auditor & Sandboxing Guide

## 1. Scope, ROE & Non-Destructive Guardrails

- **Written authorization required**: Test strictly within explicitly authorized scope using owned test accounts (`TestAccountA`), polite rate limits (`<= 4 req/sec`), and any required program header (`X-Bug-Bounty`).
- **Strict benign-canary stopping rule**: Confirm server-side template evaluation **solely with harmless arithmetic expressions** (such as `{{7*7}}` evaluating to `49`, or `{{7*'7'}}` distinguishing Jinja2 `7777777` from Twig `49`). **Never** invoke OS commands, read server files, deploy reverse shells, or establish persistence on target servers.
- **Auto-Reject Informative / OOS Filter**: Do **NOT** report Client-Side Template Injection (Vue/Angular evaluating `{{7*7}}` in browser JS while raw `curl` HTML keeps `{{7*7}}` literal) as SSTI, and do **NOT** report properly sandboxed logic-less template engines (Mustache or strictly allowlisted Liquid drops) where no security boundary is crossed.

## 2. High-ROI SSTI Audit Surfaces

Template injection occurs when an application concatenates user-controlled strings directly into a template definition (`render_template_string(user_input)`) instead of passing user data strictly as context variables (`render_template("view.html", name=user_input)`):

| Application Feature | Typical Input Vectors | Why SSTI Appears Here |
|---|---|---|
| **Custom Email / Notification Builders** | Subject lines, greeting text, unsubscribe footers | Users permitted to customize transactional templates rendered server-side |
| **Invoice / PDF / Certificate Exporters** | Company name, billing address, line-item notes | Server renders HTML template into PDF via headless browser or WeasyPrint/wkhtmltopdf |
| **CMS Themes & Marketing Landing Pages** | Custom page snippets, macro fields, dynamic titles | Legacy CMS engines evaluate embedded template syntax in user-authored blocks |
| **Custom Error & 404 Pages** | Reflected URL path or query parameter | Error handler passes raw request path into a template string compiler |
| **Webhook & Workflow Message Templates** | Custom Slack/Teams alert templates | Automation engines render message templates with broad object context |

## 3. Benign Arithmetic-Canary Fingerprinting Decision Tree

Send harmless arithmetic probes **only** and inspect the **raw HTTP response** (never rely solely on browser DevTools DOM inspection!):

| Benign Canary | Raw HTTP Output (`curl`) | Likely Template Engine Family | Next Safe Verification Step |
|---|---|---|---|
| `{{7*7}}` | `49` | Jinja2, Twig, Nunjucks, Handlebars-helper, Go `text/template` | Send `{{7*'7'}}` to separate Jinja2 (`7777777`) vs. Twig (`49`) |
| `${7*7}` | `49` | FreeMarker, Velocity, Spring EL / Thymeleaf, JSP EL | Verify expression scope (read-only math vs. sandboxed logic-less evaluator) |
| `<%= 7*7 %>` | `49` | ERB (Ruby), EJS (Node.js) | Confirm engine via harmless string literal `<%= "bb" + "check" %>` -> `bbcheck` |
| `#{7*7}` | `49` | Pug/Jade, Ruby interpolation, JSF/EL | Check raw HTTP response + confirm server-side evaluation |
| `*{7*7}` / `[[${7*7}]]` | `49` | Thymeleaf (Spring Boot) | Confirm whether expression preprocessing (`__...__`) is enabled on untrusted params |

### Critical False-Positive Check: Raw HTTP (`curl`) vs. Browser DOM
```bash
# Always inspect the raw HTTP body first to distinguish true SSTI from client-side Vue/Angular rendering
curl -sS -H "X-Bug-Bounty: <handle>" \
  "https://sandbox.example.com/preview?title=%7B%7B7*7%7D%7D" | \
  grep -oE '49|\{\{7\*7\}\}'
```
- Raw body contains literal `{{7*7}}` (and only turns into `49` inside browser JS) -> **Client-Side Template Injection** (hand off to `on-demand/client-side-expert.md`, NOT SSTI!).
- Raw body contains `49` while baseline `{{7*8}}` returns `56` -> **Confirmed Server-Side Template Evaluation**!

## 4. Offline Benign Response-Diff Verifier (With Self-Test Fixture)

```python
#!/usr/bin/env python3
"""Verify deterministic server-side arithmetic evaluation from two benign probe responses."""
def classify_ssti_responses(raw_7x7: str, raw_7x8: str) -> str:
    if "{{7*7}}" in raw_7x7 and "{{7*8}}" in raw_7x8:
        return "NOT_SSTI (literal reflection — check client-side JS or XSS encoding instead)"
    if "49" in raw_7x7 and "56" in raw_7x8 and "{{7*7}}" not in raw_7x7:
        return "CONFIRMED_SERVER_SIDE_EVALUATION (stop here; verify sandbox scope & pass to fp-check)"
    return "INCONCLUSIVE (manual inspection required)"

if __name__ == "__main__":
    assert classify_ssti_responses("Hello 49!", "Hello 56!").startswith("CONFIRMED")
    assert classify_ssti_responses("Hello {{7*7}}!", "Hello {{7*8}}!").startswith("NOT_SSTI")
    print("PASS: SSTI differential classifier self-test passed.")
```

## 5. Safe Template Engine Hardening & Remediation Patterns

Never rely on fragile blocklists (`replace("__", "")` or stripping `import`) to "sanitize" a general-purpose template engine — apply structural remediation:

| Language / Framework | Vulnerable Anti-Pattern (`CWE-1336`) | Secure Remediation Pattern |
|---|---|---|
| **Python / Flask (Jinja2)** | `render_template_string(f"Hello {user_name}")` | `render_template("hello.html", user_name=user_name)` with `autoescape=True` |
| **PHP (Twig)** | `$twig->createTemplate($userInput)->render()` | `$twig->render('hello.twig', ['name' => $userInput])` |
| **Java (FreeMarker)** | Compiling untrusted strings with default `ObjectWrapper` | Pass untrusted data as model variables only; if user templates are required, set `TemplateClassResolver.ALLOWS_NOTHING_RESOLVER` and `MemberAccessPolicy` |
| **Node.js (EJS / Pug / Handlebars)** | `ejs.render(userTemplateString)` | Precompile static templates from disk; pass user input strictly in the data object |
| **User-Authored Email Builders** | Allowing Jinja2/Twig/EJS syntax from customers | Replace with a **logic-less template language** (Mustache or Liquid with explicit allowlisted variable map) |
| **Java (Velocity / Pebble / Thymeleaf)** | User-controlled template strings or unvalidated Spring view names | Use static template files, restrict Velocity `SecureUberspector`, disable Thymeleaf preprocessing on untrusted paths |
| **Python (Mako / Django Templates)** | Passing untrusted input into Mako `Template(user_input)` or Django `Template(user_input)` | Never compile user input as Mako/Django template source; render static files with strict context dicts and `DEBUG = False` |

### Framework & ORM Adjacent Audit Checklist (Source Review)
- **Next.js / React SSR:** Verify server-rendered templates never interpolate raw user strings into template engines or unsanitized HTML props (`dangerouslySetInnerHTML`).
- **Spring Boot / Thymeleaf:** Audit controller return values that concatenate user input into view names (`return "pages/" + userPath;`) and confirm Spring DevTools is disabled in production builds.
- **Django Templates:** Confirm `DEBUG = False` in production so template exceptions cannot disclose `SECRET_KEY` or settings, and audit custom template tags for unsafe evaluation.
- **ORM Raw-Query Sink Review (Adjacent Injection Class):** While auditing server-side template/expression boundaries, also check ORM escape hatches where dynamic strings bypass parameterization (`SQLAlchemy text(user_input)`, `Django extra()/raw()/RawSQL()`, `ActiveRecord where("col = '#{input}'")`, `Sequelize sequelize.literal(input)`). Replace all raw fragments with bound parameters and strict column allowlists.

```python
# Secure Python / Flask Remediation (Separates Static Template From Untrusted Data — CWE-1336)
from flask import Flask, render_template, request

app = Flask(__name__)

@app.get("/greeting")
def greeting():
    # User input is passed strictly as a template variable, never concatenated into template source
    display_name = request.args.get("name", "Guest")[:80]
    return render_template("greeting.html", display_name=display_name)
```

## 6. Worked Example (Authorized Invoice-Preview Assessment)

1. **Observation**: On an authorized SaaS billing sandbox, the invoice footer field accepts user text and renders a preview HTML endpoint (`GET /api/v2/invoices/test_1/preview`).
2. **Benign Probe Pair**: Submit `bb9481 {{7*7}}` -> raw `curl` output returns `bb9481 49`. Submit `bb9481 {{7*8}}` -> raw `curl` output returns `bb9481 56`. Submit `bb9481 {{7*'7'}}` -> raw `curl` output returns `bb9481 7777777` (identifying Jinja2).
3. **Stop Safely**: Do **not** attempt OS command execution or file disclosure. Confirm via error/docs review that the endpoint compiles user text directly via `Template(footer).render()` rather than a logic-less sandbox.
4. **Verification & Disclosure**: Pass both raw `curl` outputs through `bug-bounty-skills/core/poc-validator.md` (`fp-check`), confirm `2/2` clean-state runs, and draft the disclosure with the exact `render_template` / logic-less Mustache fix via `bug-bounty-skills/core/report-generator.md`.

## 7. Output Format

```markdown
## SSTI Verification Summary: [Endpoint / Component]
- **Scope & Account**: [In-scope URL + Owned TestAccountA]
- **Raw HTTP Benign Proof**: [`{{7*7}} -> 49` AND `{{7*8}} -> 56` confirmed in raw `curl`]
- **Engine Fingerprint**: [Jinja2 / Twig / FreeMarker / EJS / ERB]
- **Client-vs-Server Check**: [Confirmed server-side in raw HTTP body]
- **Remediation**: [Pass input strictly as context variable or migrate to logic-less template]
- **fp-check Handoff**: [Verified via core/poc-validator.md]
```

## 8. Formal Standards Mapping & Behavioral Rules

1. **Benign arithmetic proof only.** Stop immediately after confirming deterministic server-side template evaluation; never execute OS commands, read host files, or establish persistence.
2. **Always check raw HTTP (`curl`).** Never report client-side template evaluation as SSTI.
3. **Mandatory `fp-check` handoff.** Verify via `bug-bounty-skills/core/poc-validator.md` before drafting with `bug-bounty-skills/core/report-generator.md`.
- **Standards**: [OWASP WSTG-INPV-18 (Server-Side Template Injection)](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection), [OWASP ASVS v4.0](https://owasp.org/www-project-application-security-verification-standard/), [CWE-1336](https://cwe.mitre.org/data/definitions/1336.html), [CWE-94](https://cwe.mitre.org/data/definitions/94.html), [FIRST CVSS v4.0](https://www.first.org/cvss/v4.0/specification-document), [Bugcrowd VRT](https://bugcrowd.com/vulnerability-rating-taxonomy).

---
## Top-Hunter Triage Edge & Duplicate-Avoidance Matrix

| Check First (High-ROI / Low-Duplicate) | Skip or Deprioritize (Duplicate / N/A Trap) |
|---|---|
| Custom email/invoice/PDF/webhook template fields confirmed in raw `curl` (`{{7*7}} -> 49` AND `{{7*8}} -> 56`) | Client-Side Template Injection (Vue/Angular in DOM while raw HTTP keeps `{{7*7}}` literal) |
| Adjacent ORM raw-query sinks (`text()`, `extra()`, `sequelize.literal()`) discovered during whitebox review | Sandboxed logic-less templates (Mustache/allowlisted Liquid) with no security boundary crossed |
| Stopping cleanly at benign arithmetic proof + engine fingerprint | Running OS commands or reverse shells on target servers (prohibited) |
