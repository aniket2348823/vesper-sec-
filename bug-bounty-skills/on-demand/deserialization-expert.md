---
name: deserialization-expert
description: "Authorized insecure deserialization surface auditing across Java, PHP, Python, .NET, and Ruby: format signature detection, MAC validation, and safe DTO/allowlist remediation."
---

# Authorized Insecure Deserialization Surface Auditing

## 1. Scope, ROE & Non-Destructive Guardrails

- **Written authorization required.** Only audit cookies, tokens, HTTP parameters, RPC endpoints, message queues, and source repositories explicitly in program scope.
- **Benign surface detection only.** Confirm insecure deserialization through **format signature analysis, missing MAC/AEAD integrity verification, source-code sink tracing, and harmless error/class-filter inspection** — never generate or transmit RCE gadget chains, remote shell commands, or destructive payloads against live targets.
- **Auto-Reject Informative / OOS Filter:** Drop properly MAC-signed `__VIEWSTATE` or AEAD-encrypted cookies simply because they are Base64-encoded, and drop mere presence of a library in `pom.xml`/`composer.json` when no untrusted input reaches a deserialization sink.
- **Mandatory Handoff:** Validate reachability and missing integrity/allowlist enforcement via `bug-bounty-skills/core/poc-validator.md` (`fp-check`) before reporting via `bug-bounty-skills/core/report-generator.md`.

---

## 2. Multi-Language Serialization Surface Inventory

### 2.1 Java Serialization & Filtering Surfaces
- **Wire signatures:** Hex `AC ED 00 05` (raw stream) or Base64 prefix `rO0AB`; also check GZIP-wrapped streams (`H4sI`) and `Content-Type: application/x-java-serialized-object`.
- **Entry points to audit:** HTTP cookies/parameters, JSF `javax.faces.ViewState`, RMI/JMX/JMS listeners, WebLogic T3/IIOP, Apache Dubbo RPC, and Kafka consumers decoding Java objects.
- **Filter & SBOM audit checks:**
  - Verify whether JDK 9+ JEP 290 (`ObjectInputFilter`) or JDK 17+ JEP 415 context-specific deserialization filters enforce strict class **allowlists** (not denylists), depth limits (`maxdepth`), and array/reference caps.
  - Review classpath dependencies (`pom.xml` / `build.gradle`) for legacy unmaintained libraries commonly associated with unsafe reflective sinks when paired with unfiltered `ObjectInputStream`.
  - Check for second-order deserialization (untrusted bytes stored in Redis/database/queue and deserialized later by a background worker without filtering).

### 2.2 PHP Serialization Surfaces
- **Wire signatures:** Human-readable markers `O:<len>:"ClassName":` (object), `a:<len>:{` (array), `s:<len>:"..."` (string), frequently Base64- or URL-encoded inside cookies or session blobs.
- **Entry points & configuration checks:**
  - Audit every call to `unserialize($input)` in source code: confirm whether `['allowed_classes' => false]` is explicitly passed (without it, arbitrary autoloaded classes may be instantiated).
  - Audit file-operation sinks (`file_exists`, `is_dir`, `fopen`, `stat`) for user-controlled stream wrappers (`phar://`) when file uploads exist; verify PHP disables or validates stream prefixes before filesystem calls.
  - Inspect PHP session serialization handlers (`php`, `php_serialize`, `php_binary`) for handler mismatches across front-end and back-end components.

### 2.3 Python Serialization & ML Artifact Surfaces
- **Wire signatures:** Binary Pickle protocols 2–5 start with `\x80\x02` through `\x80\x05`; protocol 0 uses ASCII opcodes (`(dp0\n`).
- **Entry points & library audit checks:**
  - Audit Redis caches, Celery task serializers (verify `task_serializer = "json"` and `accept_content = ["json"]`), Flask/Django signed cookies, and `shelve` / `dill` / `cloudpickle` / `jsonpickle` usage.
  - **AI/ML model files:** Flag `torch.load(path)` without `weights_only=True`, `.pkl` / `.joblib` loading of untrusted user-supplied models, or silent fallback from SafeTensors to Pickle.
  - **PyYAML:** Audit all `yaml.load(...)` calls to ensure `yaml.safe_load(...)` or `Loader=yaml.SafeLoader` is enforced everywhere.

### 2.4 .NET Serialization Surfaces
- **BinaryFormatter (`AAEAAAD/////` Base64 prefix):** Deprecated and disabled by default in .NET 9+, yet still present in legacy WCF, MSMQ, SignalR, and ViewState integrations. Flag any reachable `BinaryFormatter`, `LosFormatter`, `NetDataContractSerializer`, or `SoapFormatter` sink.
- **Newtonsoft.Json (`TypeNameHandling`):** Audit JSON serialization settings for `TypeNameHandling.All`, `Objects`, `Arrays`, or `Auto` (identifiable by `$type` keys in JSON traffic). Confirm `TypeNameHandling.None` or a strict `ISerializationBinder` allowlist.
- **ASP.NET `__VIEWSTATE`:** Verify `EnableViewStateMac="true"` and `ViewStateEncryptionMode="Always"` in `web.config`, and confirm `machineKey` values are rotated and never committed to public repos or shared defaults.
- **System.Text.Json & DataContractSerializer:** Confirm polymorphic type discriminators use explicit `[JsonDerivedType]` allowlists and XML `DataContractSerializer` uses explicit `knownTypes`.

### 2.5 Ruby & Node.js Serialization Surfaces
- **Ruby:** Flag `Marshal.load` (`\x04\x08` magic bytes) and `YAML.load` (instead of `YAML.safe_load`) across Rails cookies, Sidekiq jobs, and Active Job backends; verify `secret_key_base` rotation and AEAD cookie encryption.
- **Node.js:** Audit dependencies for unsafe legacy packages (`node-serialize`, unvalidated `js-yaml` custom schemas) and review `JSON.parse()` custom `reviver` callbacks for prototype-key filtering (`__proto__`, `constructor`, `prototype`).

---

## 3. Self-Testing Local Serialized Signature & MAC Auditor (Offline)

```python
import base64
import re

BINARY_SIGNATURES = {
    b"\xac\xed\x00\x05": "Java ObjectInputStream",
    b"\x80\x02": "Python Pickle (protocol 2)",
    b"\x80\x03": "Python Pickle (protocol 3)",
    b"\x80\x04": "Python Pickle (protocol 4)",
    b"\x80\x05": "Python Pickle (protocol 5)",
    b"\x04\x08": "Ruby Marshal",
    b"\xff\x01": "ASP.NET ViewState",
    b"\x00\x01\x00\x00\x00\xff\xff\xff\xff": ".NET BinaryFormatter",
}

TEXT_PATTERNS = [
    ("PHP Serialized Object", re.compile(rb'^O:\d+:"[A-Za-z0-9_\\]+":\d+:\{')),
    ("JSON.NET TypeNameHandling ($type)", re.compile(rb'"\$type"\s*:\s*"[^"]+"')),
]

def detect_serialized_blob(b64_value: str) -> str:
    padded = b64_value.strip() + "=" * (-len(b64_value.strip()) % 4)
    raw = base64.b64decode(padded, validate=False)
    for magic, label in BINARY_SIGNATURES.items():
        if raw.startswith(magic):
            return label
    for label, pattern in TEXT_PATTERNS:
        if pattern.search(raw):
            return label
    return "No known unsafe serialization header"

# Self-test fixtures (offline verification)
assert detect_serialized_blob("rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==") == "Java ObjectInputStream"
assert detect_serialized_blob("gASVBQAAAAAAAACMBHRlc3SULg==") == "Python Pickle (protocol 4)"
assert detect_serialized_blob(base64.b64encode(b'O:4:"User":1:{s:4:"role";s:4:"user";}').decode()) == "PHP Serialized Object"
assert detect_serialized_blob(base64.b64encode(b'{"id":42,"role":"user"}').decode()) == "No known unsafe serialization header"
```

---

## 4. Safe Architectural Remediation Patterns

### Java: Strict `ObjectInputFilter` Allowlist (JEP 290 / JEP 415)
```java
// Enforce strict DTO allowlist and resource bounds; reject all other classes
ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(
    "maxdepth=5;maxarray=100;maxrefs=100;com.example.dto.*;!*"
);
try (ObjectInputStream ois = new ObjectInputStream(inputStream)) {
    ois.setObjectInputFilter(filter);
    Object dto = ois.readObject();
}
```

### Python: Replace Pickle / `yaml.load` with Strict JSON/Pydantic DTOs
```python
import hmac
import hashlib
import json

def verify_and_load_dto(raw_bytes: bytes, signature_hex: str, secret: bytes) -> dict:
    expected = hmac.new(secret, raw_bytes, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature_hex):
        raise ValueError("Invalid integrity MAC")
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict) or not set(data.keys()).issubset({"user_id", "tier"}):
        raise ValueError("Unexpected schema keys")
    return data
```

### Cross-Language Hardening Checklist
- **Java:** Migrate to JSON/Protobuf DTOs; where binary streams remain mandatory, enforce JEP 290/415 allowlists and remove unused legacy gadget dependencies.
- **PHP:** Replace `unserialize()` with `json_decode()`, or require `['allowed_classes' => false]`; validate file paths to reject stream wrappers.
- **Python:** Replace Pickle with JSON/MessagePack/SafeTensors (`torch.load(..., weights_only=True)`); enforce `yaml.safe_load()`.
- **.NET:** Eliminate `BinaryFormatter`, set `TypeNameHandling.None`, enforce `EnableViewStateMac="true"`, and prefer `System.Text.Json`.
- **Ruby / Node.js:** Use `JSON.parse` / `YAML.safe_load`, strip prototype keys, and wrap all client-held tokens in AEAD (AES-GCM / ChaCha20-Poly1305) or HMAC-SHA256 verified **before** parsing.

---

## 5. Worked Redacted Example

- **Target:** Authorized staging API accepting a Base64 cookie `prefs` (`O:11:"UserProfile":2:{s:4:"lang";s:2:"en";s:5:"theme";s:5:"light";}`) with no HMAC signature.
- **Benign Verification:** Modifying a single byte of the cookie and replaying it for owned `TestAccountA` returned a PHP deserialization warning referencing `unserialize()` without `allowed_classes => false`, while modifying `lang` persisted directly into the reconstructed object state. Stopped immediately without attempting class-chain invocation.
- **FP-Check (`core/poc-validator.md`):** Confirmed missing MAC/AEAD verification, verified direct reachability on a standard user endpoint, and confirmed `unserialize()` accepts arbitrary classes. Verdict: **`TRUE POSITIVE`**.

---

## 6. Output Format

### Serialization Surface Summary
- **Language & Format:** Java / PHP / Python / .NET / Ruby / Node.js + wire magic bytes.
- **Entry Point:** Cookie / HTTP parameter / header / RPC / queue / file upload.
- **Integrity & Filtering Status:** Missing MAC/AEAD, missing allowlist (`ObjectInputFilter` / `allowed_classes => false` / `TypeNameHandling.None`), or legacy library risk.

### Verified Finding & Remediation
- **Class & CWE:** Insecure Deserialization (`CWE-502`).
- **Redacted Evidence:** Decoded signature excerpt, integrity-tamper differential, and static sink path (zero weaponized payloads).
- **Remediation:** Exact migration to JSON/Protobuf DTO + AEAD/HMAC verification + strict class allowlist diff.

---

## 7. Formal Standards Mapping & Behavioral Rules

1. **Signature & MAC checks first.** Never flag properly signed/encrypted blobs as deserialization bugs without proving missing integrity protection or reachable unsafe parsing.
2. **Stop at safe sink/surface proof.** Never generate RCE gadget payloads or execute commands on live systems.
3. **Inspect ML & background-queue surfaces.** Check Celery, Redis, Kafka, and `.pkl`/`.pt` model loaders in addition to HTTP cookies.
4. **Confirm via `fp-check`** (`bug-bounty-skills/core/poc-validator.md`) before reporting (`bug-bounty-skills/core/report-generator.md`).
- **Standards**: [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html), [OWASP Top 10 A08:2021](https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/), [OWASP ASVS v4.0](https://owasp.org/www-project-application-security-verification-standard/), [OpenJDK JEP 415](https://openjdk.org/jeps/415), [CWE-502](https://cwe.mitre.org/data/definitions/502.html), [FIRST CVSS v4.0](https://www.first.org/cvss/v4.0/specification-document).

---
## Top-Hunter Triage Edge & Duplicate-Avoidance Matrix

| Check First (High-ROI / Low-Duplicate) | Skip or Deprioritize (Duplicate / N/A Trap) |
|---|---|
| Unsigned/unencrypted cookies, hidden fields, or background queue messages carrying binary/PHP/YAML objects | Properly MAC-signed `__VIEWSTATE` or AEAD-encrypted cookies just because they are Base64 |
| `torch.load(..., weights_only=False)`, `yaml.load()` without `SafeLoader`, or `TypeNameHandling.All` in scoped OSS repos | Mere presence of a legacy JAR in `pom.xml` with no reachable deserialization entry point |
| Second-order deserialization (Redis/Celery/Kafka workers consuming untrusted blobs) | Running automated RCE gadget tools against live production systems (prohibited) |
