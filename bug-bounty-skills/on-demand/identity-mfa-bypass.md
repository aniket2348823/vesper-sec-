---
name: identity-mfa-bypass
description: "Authorized application-layer MFA, step-up authentication, and session-assurance auditing: backend verification gates, OTP lifecycle controls, WebAuthn assurance, and session rotation."
---

# Application-Layer MFA & Session Assurance Auditor

Use this skill to audit **application-layer multi-factor authentication (MFA), step-up authorization, and session-assurance controls** on authorized bug-bounty targets. This guide covers strictly software logic and server-side state validation — social engineering, phishing kits, and telecom/SIM-swap scenarios are explicitly excluded and out of scope.

## 1. Scope & Safe-Testing Guardrails

- Test **exclusively on your own dedicated test accounts** (`TestAccountA` with MFA enabled, `TestAccountB` as standard control). Never trigger OTP floods, lockouts, or recovery prompts against real users.
- Keep verification attempts bounded (`<= 10` requests) — prove whether lockout/rate-limiting is absent using a small controlled sequence rather than running large brute-force loops.
- Redact all OTP secrets, recovery codes, session cookies, and bearer tokens (`<REDACTED>`) before saving evidence.

## 2. High-ROI Application MFA & Step-Up Audit Matrix

| Control Area | What to Verify on Owned Test Accounts | Expected Secure Server Behavior |
|---|---|---|
| **Backend `mfa_verified` Enforcement** | After completing password login (Step 1) while paused on the `/mfa` challenge (Step 2), replay authenticated API/dashboard endpoints using the pre-MFA session cookie/token | Every protected backend route returns `401`/`403` until Step 2 completes on the server |
| **Step-Up Auth on Sensitive Actions** | When policy requires fresh MFA for payroll export, email/password change, API-key creation, or MFA disablement, check whether the direct API endpoint validates a fresh `amr`/`mfa_verified_at` timestamp | Backend rejects stale sessions and enforces fresh server-side re-authentication |
| **OTP Lifecycle & Reuse** | Verify TOTP/SMS/email codes expire rapidly (`<= 5 min`), invalidate immediately upon first successful use, and bind strictly to the specific user & login attempt | Replaying an already-used code or applying `Account B`'s valid code to `Account A` returns `401` |
| **Rate Limiting & Lockout** | Test whether failed OTP checks increment a server-side failure counter tied to the user/challenge ID (not just client IP headers like `X-Forwarded-For`) | Challenge invalidates after `3–5` failed attempts regardless of header/IP variation |
| **Response & Client-State Trust** | Verify the server never relies on a client-editable flag (`mfa_passed=true` cookie, JSON field, or frontend redirect) to grant full session access | MFA state stored strictly in server-side session store or cryptographically signed claim |
| **Recovery & Fallback Paths** | Audit backup codes, email recovery links, OAuth SSO login, and mobile/legacy `/api/v1/` login endpoints for unintended bypasses of enrolled MFA | Enrolled MFA enforced consistently across web, mobile, SSO, and legacy API routes |
| **WebAuthn / Passkey Downgrade** | When an organization enforces phishing-resistant FIDO2/WebAuthn hardware keys, check whether an enrolled user can still downgrade to weaker SMS/email fallback via API | Server enforces the organization's minimum required authenticator assurance level (`AAL`) |
| **Session Rotation & Revocation** | Confirm a brand-new session identifier is issued upon MFA completion and all other sessions are invalidated upon password reset or MFA re-enrollment | Old pre-MFA session ID rejected immediately after upgrade |

## 3. Safe Pre-MFA vs. Post-MFA Differential Verification Script

```python
#!/usr/bin/env python3
"""
Authorized Read-Only MFA Enforcement Verification (Owned Test Account Only)
Checks whether a pre-MFA partial session token is properly rejected by protected API routes.
"""
import os
import requests

BASE = os.environ.get("TARGET_BASE_URL", "https://sandbox.example.com")
PRE_MFA_TOKEN = os.environ["OWNED_TEST_PRE_MFA_TOKEN"]
PROTECTED_ENDPOINTS = [
    "/api/v2/account/profile",
    "/api/v2/account/api-keys",
    "/api/v2/billing/summary",
]

headers = {
    "Authorization": f"Bearer {PRE_MFA_TOKEN}",
    "X-Bug-Bounty": os.environ.get("BOUNTY_HANDLE", "researcher-handle"),
}

for path in PROTECTED_ENDPOINTS:
    r = requests.get(BASE + path, headers=headers, timeout=10)
    status = "SECURE (blocked)" if r.status_code in (401, 403) else "CHECK (unexpected access!)"
    print(f"GET {path} -> HTTP {r.status_code} | {status}")
```

## 4. Concrete Server-Side Remediation Pattern

Enforce MFA completion and step-up freshness in centralized server middleware rather than individual UI checks:

```typescript
// Centralized Express/Node middleware enforcing MFA assurance & step-up freshness
export function requireMfaAssurance(maxStepUpAgeSeconds?: number) {
  return (req: AuthRequest, res: Response, next: NextFunction) => {
    const session = req.session;
    if (!session?.userId) return res.status(401).json({ error: "Unauthenticated" });
    if (session.mfaEnrolled && !session.mfaVerified) {
      return res.status(403).json({ error: "MFA verification required" });
    }
    if (maxStepUpAgeSeconds) {
      const age = Math.floor((Date.now() - (session.mfaVerifiedAt ?? 0)) / 1000);
      if (age > maxStepUpAgeSeconds) {
        return res.status(403).json({ error: "Fresh step-up MFA required" });
      }
    }
    return next();
  };
}
```

## 5. NIST SP 800-63B Authenticator Assurance Level (AAL) Audit Checklist

When auditing enterprise SaaS, fintech, or admin portals, verify alignment against **NIST SP 800-63B** and **OWASP ASVS v4.0 Sections 2 & 3**:

| Assurance Requirement | NIST / ASVS Reference | Concrete Test on Owned Accounts |
|---|---|---|
| **AAL2 / AAL3 Step-Up Binding** | `NIST SP 800-63B §4.2–4.3`, `ASVS 2.8` | Verify step-up MFA challenge is cryptographically bound to the exact pending action (e.g., `action=change_payout_bank`) rather than a generic boolean `step_up_ok=true` reusable for another sensitive endpoint |
| **TOTP Single-Use Replay Window** | `RFC 6238`, `ASVS 2.8.5` | Submit a valid 6-digit TOTP code once, then immediately replay the exact same code within the same 30-second window on a second login attempt -> server MUST reject the replay |
| **Cross-Channel Parity** | `OWASP API2:2023`, `ASVS 2.2` | Confirm MFA is enforced identically across web UI, mobile OAuth token exchange, GraphQL mutations, passwordless magic links, and legacy `/api/v1/` endpoints |
| **Session Termination on Factor Change** | `ASVS 3.3.3`, `CWE-613` | Enroll, remove, or rotate an MFA authenticator on `TestAccountA` in Browser 1 -> confirm Browser 2's older session is invalidated or forced to re-authenticate |
| **WebAuthn Origin & RP-ID Binding** | `W3C WebAuthn L2`, `ASVS 2.8` | Verify the server validates `clientDataJSON.origin`, `rpIdHash`, `userVerification` (`UV` flag when required), single-use `challenge` expiry, and monotonic `signCount` |

## 6. Single-Use TOTP Replay-Prevention & WebAuthn Verification Pattern

```python
# Server-Side TOTP Single-Use Replay Cache & Per-Challenge Lockout (CWE-307 / CWE-294)
import time

def verify_totp_once(user_id: str, submitted_code: str, totp_verifier, redis_client) -> bool:
    lock_key = f"mfa:fail:{user_id}"
    if int(redis_client.get(lock_key) or 0) >= 5:
        raise PermissionError("MFA challenge locked after 5 failed attempts")

    replay_key = f"mfa:used:{user_id}:{submitted_code}"
    if redis_client.exists(replay_key):
        return False  # Block same-window TOTP replay (RFC 6238 / ASVS 2.8.5)

    if not totp_verifier.verify(submitted_code, valid_window=1):
        pipe = redis_client.pipeline()
        pipe.incr(lock_key)
        pipe.expire(lock_key, 300)
        pipe.execute()
        return False

    redis_client.setex(replay_key, 90, "1")
    redis_client.delete(lock_key)
    return True
```

```bash
# Safe Read-Only Session-Cookie Rotation Check (Compare Set-Cookie before vs. after Step-2 MFA)
curl -sSI -X POST -H "Cookie: session=<PRE_MFA_SESSION_REDACTED>" -H "Content-Type: application/json" \
  -H "X-Bug-Bounty: <handle>" -d '{"code":"000000"}' https://sandbox.example.com/api/v2/auth/mfa/verify | \
  grep -iE '^(http/|set-cookie:|x-ratelimit-|retry-after:)'
```

## 7. Edge Cases That Separate Top-1% MFA Findings From Noise

1. **OAuth / SSO Linking Bypass**: User enrolls MFA on password login, then links a third-party OAuth provider (`Google`/`GitHub`) that skips the application's own MFA check even when org policy requires app-enforced MFA.
2. **Invite / Password-Reset Auto-Login**: Completing a password reset or accepting a workspace invite issues a full post-MFA session cookie directly without prompting for the account's enrolled 2FA factor.
3. **API Key / Personal Access Token Scoping**: Generating a long-lived API token before MFA enforcement remains valid after the organization enables mandatory MFA for all members without revoking pre-existing tokens.
4. **Backup Code Entropy & Invalidation**: Confirm backup codes have `>= 64–80 bits` of entropy, are stored hashed (not plaintext), invalidate immediately after single use, and trigger an email security alert upon consumption.

## 8. Auto-Reject Informative Filter

Do **NOT** submit:
- Missing MFA enforcement on accounts that have not enrolled in MFA (feature request, not a vulnerability).
- "Bypassing" MFA by reusing an already fully authenticated post-MFA browser session cookie (requires prior full session compromise).
- Theoretical lack of SMS rate-limiting without testing bounded failure lockout or when rate-limiting is explicitly excluded by program policy.
- Any social-engineering, phishing, or telecom/SIM-swap scenario.

## 9. Formal Standards Mapping & Mandatory Verification Handoff

- **Standards**: `NIST SP 800-63B` (Digital Identity Guidelines — AAL2/AAL3), `OWASP ASVS v4.0 Sections 2 & 3`, `OWASP API2:2023`, `RFC 6238` (TOTP), `W3C WebAuthn`, `CWE-287` (Improper Authentication), `CWE-304` (Missing Critical Step in Authentication), `CWE-307` (Improper Restriction of Excessive Auth Attempts), `CWE-308` (Single-Factor Bypass), `CWE-613` (Insufficient Session Expiration), `Bugcrowd VRT`, `CVSS v4.0`.
- **Mandatory Handoff**: Confirm every candidate MFA/session-assurance defect across `>= 2` clean sessions on your owned test account via `bug-bounty-skills/core/poc-validator.md` (`fp-check`), then document exact pre/post-MFA HTTP traces, CVSS v3.1/v4.0 metrics, and middleware remediation in `bug-bounty-skills/core/report-generator.md`.

## 10. Worked Case Study: Auditing Step-Up MFA & Legacy API Parity

1. **Scenario**: An enterprise SaaS portal enforces step-up TOTP verification in the web UI before displaying or creating organization API keys (`POST /api/v2/org/api-keys`).
2. **Audit Observation**: Capturing the browser flow in a local HAR (`on-demand/burp-and-har-analyzer.md`) shows the UI calls `POST /api/v2/auth/step-up` (receiving `{"verified": true}`) and then immediately calls `POST /api/v2/org/api-keys` using the **unchanged** session cookie.
3. **Differential Check (Owned Test Account)**: Authenticate cleanly as `TestAccountA` in a fresh session **without** visiting the step-up screen, and send one direct `POST /api/v2/org/api-keys` request.
4. **Root-Cause Evaluation**:
   - If the backend returns `403 Fresh MFA required`: step-up is properly enforced server-side -> **FALSE POSITIVE / SECURE**.
   - If the backend returns `201 Created` with a working test API key: the step-up check was enforced only in frontend React routing (`CWE-304`) -> revoke the test key immediately, confirm `2/2` clean runs via `core/poc-validator.md`, and submit with the exact server middleware fix.

## Output Format

- Report bounded scope & ROE authority, exact affected component/version, redacted read-only or benign verification evidence (with expected vs. observed results), root-cause CWE/standard mapping, concrete remediation diff, and `fp-check` verification status.

## Behavioral Rules & Authoritative References

1. **Guardrails first, non-destructive default.** Confirm written authorization before any check and never mutate production state during read-only audits.
2. **Redact all secrets & PII.** Replace tokens, cookies, and private identifiers with `<REDACTED>` before saving evidence.
3. **Mandatory `fp-check` handoff.** Validate every candidate finding via `bug-bounty-skills/core/poc-validator.md` before drafting with `bug-bounty-skills/core/report-generator.md`.
4. **Authoritative References**: [NIST SP 800-63B (Digital Identity Guidelines)](https://pages.nist.gov/800-63-3/sp800-63b.html), [OWASP ASVS v4.0](https://owasp.org/www-project-application-security-verification-standard/), [RFC 6238 (TOTP)](https://datatracker.ietf.org/doc/html/rfc6238), [W3C WebAuthn](https://www.w3.org/TR/webauthn-2/), [CWE-287](https://cwe.mitre.org/data/definitions/287.html).

---
## Worked Example & Executable Offline Fixture

### Worked Redacted Example (Pre-MFA Session Assurance Leak)
- **Observation:** After password login (AAL1, before completing TOTP), `TestAccountA`'s partial session cookie was properly blocked on `/dashboard` (`403 MFA_REQUIRED`), but `GET /api/v1/user/api-keys` did not enforce `session.aal >= 2` and returned `TestAccountA`'s API key list.
- **FP-Check Verdict:** `TRUE POSITIVE` (NIST SP 800-63B AAL2 bypass / `CWE-287`); fixed via centralized step-up middleware on all authenticated API routers.

### Executable Offline Session Assurance (AAL) Policy Verifier (Self-Tested)
```python
def enforce_step_up(session_aal: int, route_required_aal: int, mfa_enrolled: bool) -> str:
    required = route_required_aal if mfa_enrolled else 1
    return "ALLOW" if session_aal >= required else "DENY_MFA_REQUIRED"

assert enforce_step_up(1, 2, True) == "DENY_MFA_REQUIRED"
assert enforce_step_up(2, 2, True) == "ALLOW"
assert enforce_step_up(1, 2, False) == "ALLOW"
```
