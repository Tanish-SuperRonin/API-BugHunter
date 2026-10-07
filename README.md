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

