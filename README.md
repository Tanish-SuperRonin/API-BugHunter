# API BugHunter
> **API Security Auditor** — Enterprise-grade automated vulnerability assessment and posture auditor for HTTP/REST and RCS Messaging APIs.

---

## Overview

**API BugHunter** is a modern security auditing platform engineered to evaluate API endpoints against the OWASP API Security Top 10. It probes authentication enforcement, tests object-level authorization (BOLA/IDOR), performs multi-threaded rate-limiting and DDoS resistance assessments, detects sensitive data exposures, evaluates JWT cryptography, fuzzes inputs for injection flaws, and flags CORS policy misconfigurations.

---

## Security Audit Modules

| Module | Standard | Description |
| :--- | :--- | :--- |
| **Header Security Audit** | OWASP API7 | Audits HSTS, CSP, X-Frame-Options, CORS, and detects server banner leakage. |
| **Authentication Validation** | OWASP API2 | Tests 401/403 barrier enforcement on protected endpoints against unauthenticated calls. |
| **Rate Limiting & Throttling** | OWASP API4 | Multi-threaded stress testing to verify 429 throttling and anti-DoS resiliency. |
| **BOLA / IDOR Probing** | OWASP API1 | Probes numeric and UUID object identifiers for unauthorized cross-account access. |
| **JWT Cryptographic Analysis** | OWASP API2 | Audits algorithm integrity, None-alg flaws, expiration validation, and weak secrets. |
| **CORS Policy Audit** | OWASP API7 | Detects wildcard origins (`*`), arbitrary origin reflection, and credential exposure. |
| **Sensitive Data Exposure** | OWASP API3 | Scans responses for leaked API keys, tokens, credentials, and customer PII. |
| **Input Fuzzing & Injection** | OWASP API8 | Fuzzes parameters with SQLi, Reflected XSS, Command Injection, and Path Traversal strings. |
| **HTTP Method Tampering** | OWASP API9 | Probes arbitrary verb injection (HEAD, PUT, DELETE, TRACE, PATCH) for access bypasses. |

---

## JWT verification behavior

`alg=none` in a pasted token is reported as an unverified observation, not a
vulnerability. To confirm it, provide `jwt_validation_url` (or the dashboard's
**Protected JWT Validation URL**) for a known protected endpoint. The scanner
compares the valid-token response with a forged unsigned token and reports a
critical finding only when the forged request is accepted with the same data.
Symmetric HMAC algorithms are not findings by themselves; a critical finding
requires a successful signature verification with a common weak secret.

---

## Verified BOLA testing

The BOLA module does not flag a resource just because changing an ID returns a
response. It confirms ownership first: user B must be able to read an object,
then the same object is requested as user A. Only a successful A response is a
BOLA finding.

Supply this in the dashboard's **Two-user BOLA configuration** field or as
`bola_config` to `POST /api/scan`:

```json
{
  "user_a": {"token": "token-for-user-a"},
  "user_b": {"token": "token-for-user-b"},
  "object": {"b_url": "/v1/orders/order-owned-by-b"}
}
```

For test environments, the scanner can provision random throw-away accounts
when registration and login recipes are supplied (it never guesses these
write operations):

```json
{
  "registration": {"url": "/auth/register", "body": {"email": "{email}", "password": "{password}"}},
  "login": {"url": "/auth/login", "body": {"email": "{email}", "password": "{password}"}, "token_path": "access_token"},
  "object": {
    "create": {"url": "/v1/orders", "body": {"description": "BOLA test"}, "id_path": "id"},
    "url": "/v1/orders/{id}"
  }
}
```

`object.create` is optional. If present, it is sent as user B and the returned
`id_path` (dotted path or JSON pointer) is inserted into `object.url`; this
gives the test a known B-owned resource without pre-seeding one.

When given only a base URL, the scanner looks for common OpenAPI/Swagger
documents and identifies GET object routes (`/orders/{id}`, path `id`
parameters, etc.). Discovery does not itself claim a vulnerability: two users
and a B-owned object are still required for a false-positive-resistant result.

---

## Quickstart

### 1. Requirements & Dependencies
Ensure Python 3.10+ is installed, then install dependencies:
```bash
pip install -r requirements.txt
```

### 2. Launching the Security Dashboard
```bash
python dashboard.py
```
Open your browser at:
```
http://127.0.0.1:8080
```

### 3. Testing with Local Mock API (Optional)
To test the auditor against a deliberately vulnerable local API:
```bash
python mock_api.py
```
This launches a test server on `http://127.0.0.1:5000`. You can then use the **Load Mock API Sample** button in the dashboard to execute a full audit.

---

## Architecture & Data Storage

- **Web Dashboard**: Modern, dark-mode cybersecurity UI built with clean slate navy tokens, zero clutter, and vector SVG telemetry icons.
- **Local Persistence**: All audit reports, findings, and target profiles are securely stored locally in `security_audit.db` (SQLite).
- **Extensible Architecture**: Modular auditor classes in Python for rapid expansion to custom headers, authentication flows, or corporate security policies.

