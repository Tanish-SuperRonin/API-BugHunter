import re
import json
import base64
import html
from difflib import SequenceMatcher
from urllib.parse import unquote, urljoin
from uuid import uuid4
import time
import requests
import urllib3
urllib3.disable_warnings()

# ── Common payloads ────────────────────────────────────────────────────────────

FUZZ_PAYLOADS = {
    "sql_injection": [
        "' OR '1'='1", "' OR '1'='1' --", "\" OR \"1\"=\"1",
        "1; SELECT 1--", "' UNION SELECT null--",
        "admin'--", "1' AND SLEEP(3)--", "'; WAITFOR DELAY '0:0:3'--",
        "' AND (SELECT pg_sleep(3))--",
    ],
    "xss": [
        "<script>alert(1)</script>",
        "\"><script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "javascript:alert(1)",
        "'-alert(1)-'",
    ],
    "path_traversal": [
        "../../../etc/passwd",
        "..%2F..%2F..%2Fetc%2Fpasswd",
        "....//....//etc/passwd",
    ],
    "command_injection": [
        "; ls -la",
        "| whoami",
        "`id`",
        "$(id)",
        "&& cat /etc/passwd",
        "; whoami",
        "|| id",
    ],
    "format_string": [
        "%s%s%s%s",
        "%x%x%x%x",
        "{{7*7}}",        # SSTI
        "${7*7}",
        "#{7*7}",
        "<%= 7*7 %>",
    ],
    "integer_overflow": [
        "99999999999",
        "-1",
        "0",
        "2147483647",
        "2147483648",
    ],
    "null_byte": [
        "%00",
        "\x00",
        "null",
        "undefined",
    ],
}

SQL_ERROR_PATTERNS = [
    (r"SQL syntax.*MySQL", "MySQL SQL error"),
    (r"Warning:\s*mysql_", "MySQL warning"),
    (r"MySqlClient\.", "MySQL client error"),
    (r"valid MySQL result", "MySQL result error"),
    (r"PostgreSQL.*ERROR", "PostgreSQL error"),
    (r"Warning:\s*pg_", "PostgreSQL warning"),
    (r"PG::SyntaxError", "PostgreSQL syntax error"),
    (r"SQLite/JDBCDriver", "SQLite JDBC error"),
    (r"sqlite3\.OperationalError", "SQLite operational error"),
    (r"SQLiteException", "SQLite exception"),
    (r"SQLSTATE\[[^\]]+\]", "SQLSTATE error"),
    (r"Unclosed quotation mark after the character string", "SQL Server quote error"),
    (r"Microsoft OLE DB Provider for SQL Server", "SQL Server provider error"),
    (r"ODBC SQL Server Driver", "SQL Server ODBC error"),
    (r"ORA-\d{5}", "Oracle database error"),
    (r"quoted string not properly terminated", "Oracle quote error"),
    (r"DB2 SQL error", "DB2 SQL error"),
    (r"near .+: syntax error", "Generic SQL syntax error"),
    (r"syntax error at or near", "Generic SQL syntax error"),
]

COMMAND_OUTPUT_PATTERNS = [
    (r"\buid=\d+\([^)]+\)\s+gid=\d+\([^)]+\)", "Unix id output"),
    (r"\b(root|daemon|bin|sys|www-data|apache|nginx):x:\d+:\d+:", "Unix account file content"),
    (r"\bVolume Serial Number is\b", "Windows dir output"),
    (r"\bDirectory of [A-Z]:\\", "Windows directory listing"),
]

TRAVERSAL_PATTERNS = [
    (r"\broot:x:0:0:", "Linux /etc/passwd content"),
    (r"\[boot loader\]|\[operating systems\]", "Windows boot.ini content"),
    (r"\bfor 16-bit app support\b", "Windows win.ini content"),
]

SSTI_EXPECTED = {
    "{{7*7}}": "49",
    "${7*7}": "49",
    "#{7*7}": "49",
    "<%= 7*7 %>": "49",
}

SQL_BOOLEAN_PAIRS = [
    ("' OR '1'='1", "' OR '1'='2"),
    ("1 OR 1=1", "1 OR 1=2"),
    ("admin' OR '1'='1'--", "admin' AND '1'='2'--"),
]

TIME_DELAY_HINTS = ("sleep(", "pg_sleep", "waitfor delay", "benchmark(")

SENSITIVE_PATTERNS = [
    (r'password\s*[=:]\s*\S+',                   "Password in response"),
    (r'secret\s*[=:]\s*\S+',                     "Secret in response"),
    (r'api[_-]?key\s*[=:]\s*\S+',               "API key in response"),
    (r'token\s*[=:]\s*[A-Za-z0-9+/=_.\-]{20,}', "Token in response"),
    (r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}', "Email address"),
    (r'\b(?:\d[ -]?){13,16}\b',                  "Possible credit card number"),
    (r'BEGIN (RSA|EC|OPENSSH) PRIVATE KEY',       "Private key in response"),
    (r'mongodb\+srv://[^"\'<\s]+',               "MongoDB connection string"),
    (r'mysql://[^"\'<\s]+',                      "MySQL connection string"),
    (r'AKIA[0-9A-Z]{16}',                        "AWS access key"),
    (r'ghp_[A-Za-z0-9]{36}',                    "GitHub personal access token"),
]

HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE",
                "HEAD", "OPTIONS", "TRACE", "CONNECT"]


# =============================================================================
# Module 4 — BOLA / IDOR Detector
# =============================================================================

class BOLADetector:
   
    def __init__(self, timeout=15):
        self.timeout = timeout

    def _auth_headers(self, extra_headers, user):
        headers = dict(extra_headers or {})
        token = (user or {}).get("token", "")
        if token:
            name = (user or {}).get("auth_header", "Authorization")
            headers[name] = token if token.lower().startswith(("bearer ", "basic ")) else f"Bearer {token}"
        return headers

    @staticmethod
    def _json_value(value, path):
        """Read dotted paths (access_token) and JSON pointers (/data/token)."""
        if not path:
            return None
        try:
            for part in (path.lstrip("/").split("/") if path.startswith("/") else path.split(".")):
                value = value[int(part)] if isinstance(value, list) else value[part]
            return value
        except (KeyError, IndexError, TypeError, ValueError):
            return None

    def discover_endpoints(self, base_url, extra_headers=None):
        """Discover object read routes from an OpenAPI/Swagger document."""
        for suffix in ("/openapi.json", "/swagger.json", "/api/openapi.json", "/v3/api-docs", "/api-docs"):
            source = urljoin(base_url.rstrip("/") + "/", suffix.lstrip("/"))
            try:
                response = requests.get(source, headers=extra_headers or {}, timeout=self.timeout, verify=False)
                spec = response.json() if response.ok else {}
            except (requests.RequestException, ValueError):
                continue
            api_root = base_url
            if spec.get("swagger") and spec.get("basePath"):
                api_root = urljoin(base_url.rstrip("/") + "/", str(spec["basePath"]).lstrip("/"))
            elif spec.get("openapi") and (spec.get("servers") or [{}])[0].get("url"):
                server = spec["servers"][0]["url"]
                api_root = server if server.startswith("http") else urljoin(base_url.rstrip("/") + "/", server.lstrip("/"))
            routes = []
            for path, operations in (spec.get("paths") or {}).items():
                operation = operations.get("get") if isinstance(operations, dict) else None
                if not isinstance(operation, dict):
                    continue
                params = (operations.get("parameters", []) + operation.get("parameters", []))
                has_object_parameter = "{" in path or any(
                    isinstance(p, dict) and (p.get("in") == "path" or p.get("name", "").lower() in
                    ("id", "uuid", "user_id", "object_id", "resource_id")) for p in params)
                if has_object_parameter:
                    routes.append({"url": urljoin(api_root.rstrip("/") + "/", path.lstrip("/")), "method": "GET"})
            if routes:
                return routes, source
        return [], None

    def _create_users(self, base_url, config, extra_headers):
        """Create and log in throw-away A/B accounts only with explicit recipes."""
        users = {name: dict(config.get(name) or {}) for name in ("user_a", "user_b")}
        if users["user_a"].get("token") and users["user_b"].get("token"):
            return users, None
        registration, login = config.get("registration"), config.get("login")
        if not isinstance(registration, dict) or not isinstance(login, dict):
            return users, "Two test-user tokens are required, or supply explicit registration and login recipes."
        for name in users:
            nonce = uuid4().hex[:12]
            values = {"email": f"bola-{name}-{nonce}@example.invalid", "username": f"bola_{name}_{nonce}",
                      "password": config.get("test_password", "BolaTest!9"), "name": name}
            try:
                register_url = urljoin(base_url.rstrip("/") + "/", registration["url"].lstrip("/"))
                register_body = {k: str(v).format(**values) for k, v in registration.get("body", {}).items()}
                requests.request(registration.get("method", "POST"), register_url, headers=extra_headers,
                                 json=register_body, timeout=self.timeout, verify=False)
                login_url = urljoin(base_url.rstrip("/") + "/", login["url"].lstrip("/"))
                login_body = {k: str(v).format(**values) for k, v in login.get("body", {}).items()}
                response = requests.request(login.get("method", "POST"), login_url, headers=extra_headers,
                                            json=login_body, timeout=self.timeout, verify=False)
                access_token = self._json_value(response.json(), login.get("token_path", "access_token")) if response.ok else None
                if not access_token:
                    return users, f"Could not obtain {name}'s token (HTTP {response.status_code})."
                users[name] = {"token": str(access_token)}
            except (requests.RequestException, ValueError, KeyError) as exc:
                return users, f"Could not create/log in {name}: {exc}"
        return users, None

    def _create_b_object(self, base_url, object_config, user_b, extra_headers):
        """Optionally create a B-owned test object from an explicit recipe."""
        recipe = object_config.get("create")
        if not isinstance(recipe, dict):
            return None, None
        try:
            create_url = urljoin(base_url.rstrip("/") + "/", recipe["url"].lstrip("/"))
            response = requests.request(recipe.get("method", "POST"), create_url,
                headers=self._auth_headers(extra_headers, user_b), json=recipe.get("body", {}),
                timeout=self.timeout, verify=False)
            if not response.ok:
                return None, f"User B's object could not be created (HTTP {response.status_code})."
            location = response.headers.get("Location")
            object_id = self._json_value(response.json(), recipe.get("id_path", "id"))
            object_url = location or object_config.get("url")
            if object_url and not object_url.startswith("http"):
                object_url = urljoin(base_url.rstrip("/") + "/", object_url.lstrip("/"))
            if object_url and object_id is not None:
                object_url = object_url.replace("{id}", str(object_id)).replace("{object_id}", str(object_id))
            if not object_url:
                return None, "Object creation succeeded but no Location header or object.url was supplied."
            return object_url, None
        except (requests.RequestException, ValueError, KeyError) as exc:
            return None, f"User B's object could not be created: {exc}"

    def detect(self, url: str, token: str = "", extra_headers: dict = None,
               bola_config: dict = None, endpoints: list = None) -> dict:
        """Confirm BOLA by requesting B's known object while authenticated as A."""
        config = dict(bola_config or {})
        if token and not config.get("user_a"):
            config["user_a"] = {"token": token}
        base_url = config.get("base_url") or url
        # Discovery is read-only and runs even before credentials are supplied,
        # so a base URL alone still produces a useful object-route inventory.
        discovered, source = self.discover_endpoints(base_url, extra_headers)
        users, setup_error = self._create_users(base_url, config, dict(extra_headers or {}))
        if setup_error or not users["user_a"].get("token") or not users["user_b"].get("token"):
            discovery_note = f" Discovered {len(discovered)} object route(s) in {source}." if source else ""
            return {"module": "BOLA/IDOR", "url": url, "total": 0, "passed": 0, "failed": 0,
                    "findings": [], "note": (setup_error or "Two distinct users are required; ID substitution is disabled.") + discovery_note}
        obj = config.get("object") or {}
        created_url, object_error = self._create_b_object(base_url, obj, users["user_b"], extra_headers)
        if object_error:
            return {"module": "BOLA/IDOR", "url": url, "total": 0, "passed": 0, "failed": 0,
                    "findings": [], "note": object_error}
        b_url = created_url or obj.get("b_url") or users["user_b"].get("object_url")
        if not b_url:
            hint = f" Found {len(discovered)} OpenAPI object route(s) in {source}." if source else " No OpenAPI object route was found."
            return {"module": "BOLA/IDOR", "url": url, "total": 0, "passed": 0, "failed": 0, "findings": [],
                    "note": "Supply object.b_url (a resource owned by user B)." + hint}
        b_url = b_url if b_url.startswith("http") else urljoin(base_url.rstrip("/") + "/", b_url.lstrip("/"))
        object_id = obj.get("id") or users["user_b"].get("object_id")
        if object_id is not None:
            b_url = b_url.replace("{id}", str(object_id)).replace("{object_id}", str(object_id))
        try:
            as_b = requests.get(b_url, headers=self._auth_headers(extra_headers, users["user_b"]), timeout=self.timeout, verify=False)
            if not as_b.ok:
                return {"module": "BOLA/IDOR", "url": b_url, "total": 0, "passed": 0, "failed": 0, "findings": [],
                        "note": f"User B cannot read the configured object (HTTP {as_b.status_code}); ownership was not established."}
            as_a = requests.get(b_url, headers=self._auth_headers(extra_headers, users["user_a"]), timeout=self.timeout, verify=False)
        except requests.RequestException as exc:
            return {"module": "BOLA/IDOR", "url": b_url, "total": 0, "passed": 0, "failed": 0, "findings": [], "error": str(exc)}
        vulnerable = as_a.status_code < 400 and bool(as_a.content)
        finding = {"status": "FAIL" if vulnerable else "PASS", "severity": "HIGH" if vulnerable else "INFO",
                   "title": "Confirmed BOLA: user A accessed user B's object" if vulnerable else "BOLA protection blocked user A from user B's object",
                   "endpoint": b_url,
                   "evidence": f"User B GET: HTTP {as_b.status_code}; user A GET: HTTP {as_a.status_code} ({len(as_a.content)}B).",
                   "remediation": "Enforce object-level authorization: verify the authenticated user owns the object or has an explicit grant." if vulnerable else ""}
        return {"module": "BOLA/IDOR", "url": b_url, "total": 1, "passed": int(not vulnerable),
                "failed": int(vulnerable), "findings": [finding], "discovery_source": source}

    def legacy_detect(self, url: str, token: str = "",
               extra_headers: dict = None) -> dict:
        findings = []
        headers  = dict(extra_headers or {})
        if token:
            headers["Authorization"] = f"Bearer {token}"

        # Extract numeric IDs from URL  e.g. /users/42/profile
        id_positions = list(re.finditer(r'/(\d+)', url))

        if not id_positions:
            return {
                "module":   "BOLA/IDOR",
                "url":      url,
                "findings": [],
                "note":     "No numeric IDs found in URL — try parameterised endpoints",
            }

        # Baseline response
        try:
            baseline = requests.get(url, headers=headers,
                                    timeout=self.timeout, verify=False)
            baseline_len  = len(baseline.content)
            baseline_code = baseline.status_code
        except Exception as e:
            return {"module": "BOLA/IDOR", "url": url,
                    "findings": [], "error": str(e)}

        for match in id_positions:
            original_id = int(match.group(1))
            test_ids    = {original_id + 1, original_id - 1,
                           0, 1, 9999, 99999}
            test_ids.discard(original_id)

            for tid in sorted(test_ids):
                if tid < 0:
                    continue
                test_url = url[:match.start(1)] + str(tid) + url[match.end(1):]
                try:
                    resp = requests.get(test_url, headers=headers,
                                        timeout=self.timeout, verify=False)
                    # Potential IDOR: different ID, non-404, body has content
                    if (resp.status_code not in [401, 403, 404]
                            and len(resp.content) > 50
                            and resp.status_code < 400):
                        severity = "HIGH" if resp.status_code == 200 else "MEDIUM"
                        findings.append({
                            "status":      "FAIL",
                            "severity":    severity,
                            "title":       f"Possible IDOR: ID {original_id} → {tid}",
                            "endpoint":    test_url,
                            "evidence":    (f"Original ID {original_id} → HTTP {baseline_code} "
                                           f"({baseline_len}B). "
                                           f"Test ID {tid} → HTTP {resp.status_code} "
                                           f"({len(resp.content)}B) — data returned"),
                            "remediation": (
                                "Implement object-level authorisation: verify the "
                                "authenticated user owns or has permission to access "
                                "the requested resource before returning data."
                            ),
                        })
                    else:
                        findings.append({
                            "status":   "PASS",
                            "severity": "INFO",
                            "title":    f"ID {original_id} → {tid}: access correctly blocked",
                            "endpoint": test_url,
                            "evidence": f"HTTP {resp.status_code}",
                            "remediation": "",
                        })
                except Exception as e:
                    findings.append({"status": "ERROR", "severity": "INFO",
                                     "title": f"ID {tid}: request failed",
                                     "endpoint": test_url,
                                     "evidence": str(e), "remediation": ""})

        passed = sum(1 for f in findings if f["status"] == "PASS")
        failed = sum(1 for f in findings if f["status"] == "FAIL")
        return {
            "module": "BOLA/IDOR", "url": url,
            "total": len(findings), "passed": passed, "failed": failed,
            "findings": findings,
        }


# =============================================================================
# Module 5 — JWT Analyser
# =============================================================================

class JWTAnalyser:
    """
    Analyses JWT tokens for common vulnerabilities:
      - Algorithm confusion (none / HS256 → RS256)
      - Weak secret detection (common secrets)
      - Expiry / claims inspection
      - Sensitive data in payload
    """

    WEAK_SECRETS = [
        "secret", "password", "123456", "test", "changeme",
        "mysecret", "jwt_secret", "supersecret", "admin",
        "key", "private", "token", "", "null",
    ]

    @staticmethod
    def _none_token(payload):
        header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
        body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).rstrip(b"=").decode()
        return f"{header}.{body}."

    def _verify_none_acceptance(self, token, payload, validation_url, extra_headers):
        """Only a protected endpoint accepting a forged token confirms this flaw."""
        headers = dict(extra_headers or {})
        for name in list(headers):
            if name.lower() == "authorization":
                del headers[name]
        try:
            headers["Authorization"] = f"Bearer {token}"
            baseline = requests.get(validation_url, headers=headers, timeout=15, verify=False)
            del headers["Authorization"]
            anonymous = requests.get(validation_url, headers=headers, timeout=15, verify=False)
            headers["Authorization"] = f"Bearer {self._none_token(payload)}"
            forged = requests.get(validation_url, headers=headers, timeout=15, verify=False)
        except requests.RequestException as exc:
            return None, f"Validation request failed: {exc}"
        accepted = (baseline.status_code < 400 and anonymous.status_code >= 400 and forged.status_code < 400 and
                    bool(forged.content) and forged.content == baseline.content)
        return accepted, f"Valid-token HTTP {baseline.status_code}; anonymous HTTP {anonymous.status_code}; forged alg=none HTTP {forged.status_code}."

    def analyse(self, token: str, validation_url: str = "",
                extra_headers: dict = None) -> dict:
        findings = []
        token    = token.strip()

        parts = token.split(".")
        if len(parts) != 3:
            return {"module": "JWT", "findings": [],
                    "error": "Not a valid JWT (expected 3 dot-separated parts)"}

        # ── Decode header & payload ───────────────────────────────────────────
        def decode_part(p):
            p += "=" * (-len(p) % 4)
            try:
                return json.loads(base64.urlsafe_b64decode(p).decode("utf-8", errors="replace"))
            except Exception:
                return {}

        header  = decode_part(parts[0])
        payload = decode_part(parts[1])

        # ── Check 1: Algorithm ────────────────────────────────────────────────
        alg = header.get("alg", "").upper()
        if alg == "NONE":
            findings.append({
                "status": "INFO", "severity": "MEDIUM",
                "title":  "JWT declares alg=none; server acceptance is not verified",
                "evidence": f"Header: {header}",
                "remediation": "Reject any JWT with alg=none. Enforce RS256 or HS256.",
            })
            if validation_url:
                accepted, evidence = self._verify_none_acceptance(token, payload, validation_url, extra_headers)
                findings.append({
                    "status": "FAIL" if accepted else "PASS" if accepted is False else "INFO",
                    "severity": "CRITICAL" if accepted else "INFO",
                    "title": "Confirmed alg=none signature bypass" if accepted else "alg=none token rejected by protected endpoint" if accepted is False else "alg=none acceptance test could not run",
                    "evidence": evidence,
                    "remediation": "Reject alg=none before claims are processed." if accepted else "",
                })
        elif alg in ["HS256", "HS384", "HS512"]:
            findings.append({
                "status": "PASS", "severity": "INFO",
                "title":  f"Symmetric algorithm {alg} — secret could be brute-forced",
                "evidence": f"alg: {alg}",
                "title": f"JWT uses symmetric algorithm {alg}",
                "remediation": "",
            })
        else:
            findings.append({
                "status": "PASS", "severity": "INFO",
                "title":  f"Algorithm {alg} acceptable",
                "evidence": f"alg: {alg}", "remediation": "",
            })

        # ── Check 2: Expiry ───────────────────────────────────────────────────
        exp = payload.get("exp")
        if not exp:
            findings.append({
                "status": "FAIL", "severity": "HIGH",
                "title":  "JWT has no expiry (exp) claim — token never expires",
                "evidence": f"Payload keys: {list(payload.keys())}",
                "remediation": "Always include exp claim. Recommended: 15 min–1 hour.",
            })
        else:
            import time as _t
            remaining = exp - _t.time()
            if remaining < 0:
                findings.append({
                    "status": "FAIL", "severity": "LOW",
                    "title":  "JWT is expired",
                    "evidence": f"exp={exp} (expired {abs(remaining):.0f}s ago)",
                    "remediation": "Refresh or reissue the token.",
                })
            else:
                findings.append({
                    "status": "PASS", "severity": "INFO",
                    "title":  f"JWT expires in {remaining:.0f}s",
                    "evidence": f"exp={exp}", "remediation": "",
                })

        # ── Check 3: Sensitive data in payload ────────────────────────────────
        payload_str = json.dumps(payload).lower()
        for pattern, label in SENSITIVE_PATTERNS:
            if re.search(pattern, payload_str, re.IGNORECASE):
                findings.append({
                    "status": "FAIL", "severity": "HIGH",
                    "title":  f"Sensitive data in JWT payload: {label}",
                    "evidence": "Found in decoded payload (not encrypted)",
                    "remediation": "Never store secrets/PII in JWT payload — it is only base64 encoded, not encrypted.",
                })

        # ── Check 4: Common weak secrets (HMAC only) ──────────────────────────
        if alg.startswith("HS"):
            import hmac as _hmac
            import hashlib as _hl
            sign_input = f"{parts[0]}.{parts[1]}".encode()
            digest = {"HS256": _hl.sha256, "HS384": _hl.sha384, "HS512": _hl.sha512}.get(alg)
            try:
                given_sig = base64.urlsafe_b64decode(parts[2] + "=" * (-len(parts[2]) % 4))
            except Exception:
                given_sig = b""
            for secret in self.WEAK_SECRETS:
                computed = _hmac.new(secret.encode(), sign_input, digest).digest()
                if _hmac.compare_digest(computed, given_sig):
                    findings.append({
                        "status": "FAIL", "severity": "CRITICAL",
                        "title":  f"JWT signed with weak secret: '{secret}'",
                        "evidence": "Signature verified with common secret",
                        "remediation": "Use a cryptographically random secret ≥ 32 bytes.",
                    })
                    break
            else:
                findings.append({
                    "status": "PASS", "severity": "INFO",
                    "title":  "Secret not in common weak-secret list",
                    "evidence": "Checked against common secrets", "remediation": "",
                })

        passed = sum(1 for f in findings if f["status"] == "PASS")
        failed = sum(1 for f in findings if f["status"] == "FAIL")
        return {
            "module": "JWT", "header": header, "payload": payload,
            "total": len(findings), "passed": passed, "failed": failed,
            "findings": findings,
        }


# =============================================================================
# Module 6 — CORS Misconfiguration
# =============================================================================

class CORSAuditor:
    """
    Tests CORS policy against a list of malicious origin values.
    """

    BAD_ORIGINS = [
        "https://evil.com",
        "https://attacker.example",
        "null",
        "http://localhost",
        "https://sub.TARGET.evil.com",   # replaced at runtime
    ]

    def __init__(self, timeout=15):
        self.timeout = timeout

    def audit(self, url: str, extra_headers: dict = None) -> dict:
        findings = []
        base_headers = dict(extra_headers or {})

        from urllib.parse import urlparse
        parsed = urlparse(url)
        target_host = parsed.netloc

        origins = [o.replace("TARGET", target_host)
                   for o in self.BAD_ORIGINS]

        for origin in origins:
            h = {**base_headers, "Origin": origin}
            try:
                resp = requests.options(url, headers=h,
                                        timeout=self.timeout, verify=False)
                acao = resp.headers.get("Access-Control-Allow-Origin", "")
                acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()

                if acao == "*" and acac == "true":
                    findings.append({
                        "status": "FAIL", "severity": "CRITICAL",
                        "title":  "CORS: wildcard + credentials allowed",
                        "evidence": f"ACAO: {acao}, ACAC: {acac} for origin={origin}",
                        "remediation": "Never combine Access-Control-Allow-Origin: * with Allow-Credentials: true.",
                    })
                elif acao == origin:
                    sev = "HIGH" if acac == "true" else "MEDIUM"
                    findings.append({
                        "status": "FAIL", "severity": sev,
                        "title":  f"CORS: untrusted origin '{origin}' reflected",
                        "evidence": f"ACAO: {acao}, ACAC: {acac}",
                        "remediation": "Validate Origin against an explicit allowlist. Do not reflect arbitrary origins.",
                    })
                elif acao == "null":
                    findings.append({
                        "status": "FAIL", "severity": "MEDIUM",
                        "title":  "CORS: null origin accepted",
                        "evidence": f"ACAO: null",
                        "remediation": "Never allow null origin — it can be sent by sandboxed iframes.",
                    })
                else:
                    findings.append({
                        "status": "PASS", "severity": "INFO",
                        "title":  f"Origin '{origin}' correctly rejected",
                        "evidence": f"ACAO: '{acao}'", "remediation": "",
                    })
            except Exception as e:
                findings.append({"status": "ERROR", "severity": "INFO",
                                 "title": f"CORS test failed for {origin}",
                                 "evidence": str(e), "remediation": ""})

        passed = sum(1 for f in findings if f["status"] == "PASS")
        failed = sum(1 for f in findings if f["status"] == "FAIL")
        return {
            "module": "CORS", "url": url,
            "total": len(findings), "passed": passed, "failed": failed,
            "findings": findings,
        }


# =============================================================================
# Module 7 — Sensitive Data Exposure
# =============================================================================

class SensitiveDataDetector:
    """
    Scans API response bodies for accidentally exposed secrets,
    credentials, PII, and internal stack traces.
    """

    def __init__(self, timeout=15):
        self.timeout = timeout

    def scan(self, url: str, extra_headers: dict = None) -> dict:
        findings = []
        try:
            resp = requests.get(url, headers=extra_headers or {},
                                timeout=self.timeout, verify=False)
            body = resp.text
        except Exception as e:
            return {"module": "SensitiveData", "url": url,
                    "findings": [], "error": str(e)}

        for pattern, label in SENSITIVE_PATTERNS:
            matches = re.findall(pattern, body, re.IGNORECASE)
            if matches:
                findings.append({
                    "status": "FAIL", "severity": "HIGH",
                    "title":  f"Sensitive data exposure: {label}",
                    "evidence": f"Pattern matched {len(matches)} time(s) in response body",
                    "remediation": f"Remove or mask {label} from API responses.",
                })

        # Stack trace / debug info
        debug_patterns = [
            (r'Traceback \(most recent call last\)', "Python stack trace"),
            (r'at [A-Za-z]+\.[A-Za-z]+\(.*\.java:\d+\)', "Java stack trace"),
            (r'System\.Exception|StackTrace',          "C# exception"),
            (r'SQLSTATE\[',                            "SQL error message"),
            (r'ORA-\d{5}',                            "Oracle DB error"),
            (r'Warning: mysql_',                       "MySQL warning"),
            (r'"debug"\s*:\s*true',                   "Debug mode enabled"),
            (r'X-Debug-Token',                        "Symfony debug token"),
        ]
        for pat, label in debug_patterns:
            if re.search(pat, body, re.IGNORECASE):
                findings.append({
                    "status": "FAIL", "severity": "MEDIUM",
                    "title":  f"Debug/error info exposed: {label}",
                    "evidence": "Pattern found in response body",
                    "remediation": "Disable debug mode in production. Use generic error messages.",
                })

        if not findings:
            findings.append({
                "status": "PASS", "severity": "INFO",
                "title":  "No obvious sensitive data found in response",
                "evidence": f"HTTP {resp.status_code}, {len(body)} bytes scanned",
                "remediation": "",
            })

        passed = sum(1 for f in findings if f["status"] == "PASS")
        failed = sum(1 for f in findings if f["status"] == "FAIL")
        return {
            "module": "SensitiveData", "url": url,
            "status_code": resp.status_code,
            "total": len(findings), "passed": passed, "failed": failed,
            "findings": findings,
        }


# =============================================================================
# Module 8 — Input Fuzzer
# =============================================================================

class InputFuzzer:
    """
    Baseline-aware replacement for InputFuzzer.

    Defined later in the module so dashboard.py and security_scanner.py keep
    using the same public InputFuzzer name without caller changes.
    """

    BASELINE_VALUE = "auditor_baseline_probe"

    def __init__(self, timeout=15):
        self.timeout = timeout

    def fuzz(self, url: str,
             categories: list = None,
             method: str = "GET",
             param_names: list = None,
             extra_headers: dict = None) -> dict:
        cats = [c for c in (categories or list(FUZZ_PAYLOADS.keys()))
                if c in FUZZ_PAYLOADS]
        params = param_names or ["id", "q", "search", "input", "name", "user"]
        headers = dict(extra_headers or {})
        method = (method or "GET").upper()
        findings = []
        seen = set()
        baselines = {}

        for param in params:
            try:
                resp, elapsed = self._send_request(
                    url, method, param, self.BASELINE_VALUE, headers
                )
                baselines[param] = {
                    "status_code": resp.status_code,
                    "body": resp.text,
                    "elapsed": elapsed,
                }
            except Exception:
                baselines[param] = {
                    "status_code": None,
                    "body": "",
                    "elapsed": 0,
                }

        for cat in cats:
            for payload in FUZZ_PAYLOADS.get(cat, []):
                for param in params:
                    try:
                        resp, elapsed = self._send_request(
                            url, method, param, payload, headers
                        )
                        finding = self._analyse_response(
                            url, param, payload, cat, resp.status_code,
                            resp.text, baselines.get(param), elapsed
                        )
                        self._append_unique(findings, seen, finding)

                    except requests.exceptions.Timeout:
                        if self._is_time_payload(payload):
                            self._append_unique(findings, seen, {
                                "status": "FAIL", "severity": "HIGH",
                                "title": f"[{cat}] Time-based response delay on param '{param}'",
                                "endpoint": url,
                                "evidence": f"Payload: {payload!r} exceeded {self.timeout}s timeout",
                                "remediation": "Use parameterised queries / prepared statements. Avoid building commands or queries with string concatenation.",
                            })
                    except Exception:
                        pass

            if cat == "sql_injection":
                for finding in self._test_sql_boolean_pairs(
                        url, method, params, headers, baselines):
                    self._append_unique(findings, seen, finding)

        if not findings:
            findings.append({
                "status": "PASS", "severity": "INFO",
                "title": f"No obvious injection responses across {len(cats)} categories",
                "endpoint": url, "evidence": "", "remediation": "",
            })

        passed = sum(1 for f in findings if f["status"] == "PASS")
        failed = sum(1 for f in findings if f["status"] == "FAIL")
        return {
            "module": "InputFuzzer", "url": url,
            "categories_tested": cats,
            "total": len(findings), "passed": passed, "failed": failed,
            "findings": findings,
        }

    def _send_request(self, url, method, param, value, headers):
        req_headers = dict(headers or {})
        start = time.monotonic()

        if method in ("GET", "DELETE", "HEAD", "OPTIONS"):
            resp = requests.request(
                method, url, params={param: value}, headers=req_headers,
                timeout=self.timeout, verify=False
            )
        else:
            content_type = req_headers.get("Content-Type", "").lower()
            if "application/x-www-form-urlencoded" in content_type:
                resp = requests.request(
                    method, url, data={param: value}, headers=req_headers,
                    timeout=self.timeout, verify=False
                )
            else:
                req_headers.setdefault("Content-Type", "application/json")
                resp = requests.request(
                    method, url, json={param: value}, headers=req_headers,
                    timeout=self.timeout, verify=False
                )

        return resp, time.monotonic() - start

    def _analyse_response(self, url, param, payload, cat, code, body,
                          baseline=None, elapsed=0):
        baseline = baseline or {}
        baseline_code = baseline.get("status_code")
        baseline_body = baseline.get("body") or ""
        baseline_elapsed = baseline.get("elapsed") or 0

        body_norm = self._normalise_body(body)
        baseline_norm = self._normalise_body(baseline_body)

        if code >= 500 and (baseline_code is None or baseline_code < 500):
            return {
                "status": "FAIL", "severity": "HIGH",
                "title": f"[{cat}] Server error on param '{param}' - possible injection",
                "endpoint": url,
                "evidence": f"Payload: {payload!r} returned HTTP {code}; baseline returned HTTP {baseline_code}",
                "remediation": "Sanitise all user input server-side. Use parameterised queries.",
            }

        if cat == "sql_injection":
            for pattern, label in SQL_ERROR_PATTERNS:
                if (re.search(pattern, body_norm, re.IGNORECASE)
                        and not re.search(pattern, baseline_norm, re.IGNORECASE)):
                    return {
                        "status": "FAIL", "severity": "HIGH",
                        "title": f"[SQLi] Database error exposed for param '{param}'",
                        "endpoint": url,
                        "evidence": f"{label} after payload {payload!r}",
                        "remediation": "Use prepared statements or ORM parameter binding. Return generic errors to clients.",
                    }

            if (self._is_time_payload(payload)
                    and elapsed >= max(2.5, baseline_elapsed + 2.0)):
                return {
                    "status": "FAIL", "severity": "HIGH",
                    "title": f"[SQLi] Time-based injection signal for param '{param}'",
                    "endpoint": url,
                    "evidence": f"Payload {payload!r} took {elapsed:.2f}s; baseline took {baseline_elapsed:.2f}s",
                    "remediation": "Use parameterised queries and database timeouts. Do not concatenate request values into SQL.",
                }

        if cat == "xss" and payload in (body or "") and payload not in baseline_body:
            return {
                "status": "FAIL", "severity": "HIGH",
                "title": f"[XSS] Unescaped payload reflected for param '{param}'",
                "endpoint": url,
                "evidence": f"Payload {payload!r} found verbatim in response body",
                "remediation": "HTML-encode all output. Set Content-Security-Policy.",
            }

        if cat == "command_injection":
            for pattern, label in COMMAND_OUTPUT_PATTERNS:
                if (re.search(pattern, body_norm, re.IGNORECASE)
                        and not re.search(pattern, baseline_norm, re.IGNORECASE)):
                    return {
                        "status": "FAIL", "severity": "CRITICAL",
                        "title": f"[CommandInjection] Command output for param '{param}'",
                        "endpoint": url,
                        "evidence": f"{label} after payload {payload!r}",
                        "remediation": "Avoid shell execution with user input. Use allowlists and argument arrays for required system calls.",
                    }

        if cat == "format_string":
            expected = SSTI_EXPECTED.get(payload)
            if expected and expected in body_norm and expected not in baseline_norm:
                return {
                    "status": "FAIL", "severity": "CRITICAL",
                    "title": f"[SSTI] Template injection - 7*7 evaluated for param '{param}'",
                    "endpoint": url,
                    "evidence": f"Payload {payload!r} produced {expected!r} in response",
                    "remediation": "Never render user input through a template engine. Use sandboxed rendering.",
                }

        if cat == "path_traversal":
            for pattern, label in TRAVERSAL_PATTERNS:
                if (re.search(pattern, body_norm, re.IGNORECASE)
                        and not re.search(pattern, baseline_norm, re.IGNORECASE)):
                    return {
                        "status": "FAIL", "severity": "CRITICAL",
                        "title": f"[PathTraversal] File content exposed via param '{param}'",
                        "endpoint": url,
                        "evidence": f"{label} after payload {payload!r}",
                        "remediation": "Validate and canonicalise all file paths. Restrict reads to an allowlisted base directory.",
                    }

        return None

    def _test_sql_boolean_pairs(self, url, method, params, headers, baselines):
        findings = []

        for param in params:
            baseline = baselines.get(param, {})
            baseline_body = baseline.get("body") or ""
            baseline_code = baseline.get("status_code")

            for true_payload, false_payload in SQL_BOOLEAN_PAIRS:
                try:
                    true_resp, _ = self._send_request(
                        url, method, param, true_payload, headers
                    )
                    false_resp, _ = self._send_request(
                        url, method, param, false_payload, headers
                    )
                except Exception:
                    continue

                true_body = true_resp.text or ""
                false_body = false_resp.text or ""
                if not true_body and not false_body:
                    continue

                true_false_ratio = self._similarity(true_body, false_body)
                true_base_ratio = self._similarity(true_body, baseline_body)
                length_delta = abs(len(true_body) - len(false_body))
                larger = max(len(true_body), len(false_body), 1)

                status_changed = (
                    true_resp.status_code != false_resp.status_code
                    and true_resp.status_code == baseline_code
                )
                body_changed = (
                    true_false_ratio < 0.82
                    and true_base_ratio > 0.75
                    and length_delta / larger > 0.20
                )

                if status_changed or body_changed:
                    findings.append({
                        "status": "FAIL", "severity": "MEDIUM",
                        "title": f"[SQLi] Boolean-based response difference for param '{param}'",
                        "endpoint": url,
                        "evidence": (
                            f"True payload {true_payload!r} returned HTTP {true_resp.status_code} "
                            f"({len(true_body)}B); false payload {false_payload!r} returned "
                            f"HTTP {false_resp.status_code} ({len(false_body)}B)"
                        ),
                        "remediation": "Use prepared statements or ORM parameter binding. Avoid string-built SQL predicates.",
                    })
                    break

        return findings

    def _normalise_body(self, body):
        return html.unescape(unquote(body or ""))

    def _similarity(self, left, right):
        if not left and not right:
            return 1.0
        return SequenceMatcher(None, left or "", right or "").ratio()

    def _is_time_payload(self, payload):
        return any(hint in payload.lower() for hint in TIME_DELAY_HINTS)

    def _append_unique(self, findings, seen, finding):
        if not finding:
            return
        key = (
            finding.get("title"),
            finding.get("endpoint"),
            finding.get("evidence"),
        )
        if key in seen:
            return
        seen.add(key)
        findings.append(finding)


# =============================================================================
# Module 9 — HTTP Method Tampering
# =============================================================================

class MethodTamperer:
    """
    Tests each endpoint with every HTTP method (GET, POST, PUT, DELETE,
    PATCH, HEAD, OPTIONS, TRACE) and flags unexpected 2xx responses
    that could indicate missing method-level access control.
    """

    def __init__(self, timeout=15):
        self.timeout = timeout

    def test(self, url: str,
             allowed_methods: list = None,
             extra_headers: dict = None) -> dict:
        """
        Args:
            url             Target endpoint
            allowed_methods Methods the user says SHOULD work (e.g. ['GET'])
            extra_headers
        """
        allowed  = [m.upper() for m in (allowed_methods or [])]
        headers  = dict(extra_headers or {})
        findings = []

        for method in HTTP_METHODS:
            try:
                resp = requests.request(
                    method, url, headers=headers,
                    timeout=self.timeout, verify=False,
                    allow_redirects=False
                )
                code = resp.status_code

                is_success   = code < 300
                is_allowed   = method in allowed
                is_405       = code == 405
                is_info_leak = (method == "TRACE" and "TRACE" in resp.text.upper())

                if method == "TRACE" and is_success:
                    findings.append({
                        "status": "FAIL", "severity": "MEDIUM",
                        "title":  "TRACE method enabled — XST risk",
                        "endpoint": url,
                        "evidence": f"HTTP {code} — TRACE should always be disabled",
                        "remediation": "Disable TRACE in web server / API gateway config.",
                    })
                elif method == "OPTIONS":
                    allow_header = resp.headers.get("Allow", "")
                    findings.append({
                        "status": "PASS", "severity": "INFO",
                        "title":  f"OPTIONS → Allow: {allow_header or '(not set)'}",
                        "endpoint": url,
                        "evidence": f"HTTP {code}", "remediation": "",
                    })
                elif is_success and not is_allowed and allowed:
                    findings.append({
                        "status": "FAIL", "severity": "HIGH",
                        "title":  f"Unexpected {method} succeeded (HTTP {code})",
                        "endpoint": url,
                        "evidence": f"{method} {url} → HTTP {code} (not in allowed: {allowed})",
                        "remediation": (
                            f"Restrict endpoint to allowed methods only. "
                            f"Return 405 for {method}."
                        ),
                    })
                elif is_405:
                    findings.append({
                        "status": "PASS", "severity": "INFO",
                        "title":  f"{method} correctly returns 405",
                        "endpoint": url, "evidence": f"HTTP 405", "remediation": "",
                    })
                else:
                    findings.append({
                        "status": "PASS", "severity": "INFO",
                        "title":  f"{method} → HTTP {code}",
                        "endpoint": url, "evidence": f"HTTP {code}", "remediation": "",
                    })

            except Exception as e:
                findings.append({
                    "status": "ERROR", "severity": "INFO",
                    "title":  f"{method} failed", "endpoint": url,
                    "evidence": str(e), "remediation": "",
                })

        passed = sum(1 for f in findings if f["status"] == "PASS")
        failed = sum(1 for f in findings if f["status"] == "FAIL")
        return {
            "module": "MethodTampering", "url": url,
            "allowed_methods": allowed,
            "total": len(findings), "passed": passed, "failed": failed,
            "findings": findings,
        }


# =============================================================================
# Convenience printer
# =============================================================================

def print_module_result(result: dict):
    mod  = result.get("module", "?")
    url  = result.get("url", "")
    t    = result.get("total", 0)
    p    = result.get("passed", 0)
    f    = result.get("failed", 0)
    print(f"\n{'='*65}")
    print(f"MODULE: {mod}  |  {url}")
    print(f"Total: {t} | ✅ {p} | ❌ {f}")
    print(f"{'─'*65}")
    for finding in result.get("findings", []):
        icon = "✅" if finding["status"] == "PASS" else \
               ("⚠️ " if finding["status"] == "ERROR" else "❌")
        sev  = f"[{finding['severity']}] " if finding["severity"] != "INFO" else ""
        print(f"{icon} {sev}{finding['title']}")
        if finding.get("evidence") and finding["status"] != "PASS":
            print(f"   Evidence:    {finding['evidence']}")
        if finding.get("remediation"):
            print(f"   Fix:         {finding['remediation']}")
    print("="*65)


# =============================================================================
# CLI self-test
# =============================================================================

if __name__ == "__main__":
    import sys
    base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
    url  = f"{base}/api/v1/status"

    print_module_result(BOLADetector().detect(
        f"{base}/api/v1/messages/1", token="test_token_123"))

    print_module_result(CORSAuditor().audit(url))

    print_module_result(SensitiveDataDetector().scan(url))

    print_module_result(InputFuzzer().fuzz(
        url, categories=["sql_injection", "xss"]))

    print_module_result(MethodTamperer().test(
        url, allowed_methods=["GET"]))
