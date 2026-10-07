import requests
import urllib3
urllib3.disable_warnings()


class AuthenticationValidator:
    def __init__(self, timeout=15):
        self.timeout = timeout

    # ─────────────────────────────────────────────────────────────────────────

    def validate(self, endpoints: list, global_headers: dict = None) -> dict:
        """
        Test a list of endpoints.

        Each endpoint dict must have:
            url       str   Full URL
            method    str   GET / POST / PUT / DELETE / PATCH
            protected bool  True = should require auth
            token     str   (optional) token to use for the "with-auth" pass

        global_headers are merged into every request (e.g. custom API key header).
        """
        results  = []
        passed   = 0
        failed   = 0

        for ep in endpoints:
            no_auth = self._test_no_auth(ep, global_headers)
            results.append(no_auth)
            if no_auth["status"] == "PASS":
                passed += 1
            else:
                failed += 1

            token = ep.get("token", "")
            if token:
                with_auth = self._test_with_auth(ep, token, global_headers)
                results.append(with_auth)
                if with_auth["status"] == "PASS":
                    passed += 1
                else:
                    failed += 1

        return {
            "total":   len(results),
            "passed":  passed,
            "failed":  failed,
            "results": results,
        }

    # ─────────────────────────────────────────────────────────────────────────

    def _send(self, method, url, headers):
        try:
            resp = requests.request(
                method.upper(), url,
                headers=headers,
                timeout=self.timeout,
                verify=False,
                allow_redirects=False
            )
            return resp.status_code, None
        except requests.exceptions.RequestException as e:
            return None, str(e)

    def _test_no_auth(self, ep: dict, global_headers: dict) -> dict:
        url       = ep["url"]
        method    = ep.get("method", "GET")
        protected = ep.get("protected", True)
        headers   = dict(global_headers or {})

        status_code, err = self._send(method, url, headers)

        if err:
            return {
                "check":    "no_auth",
                "endpoint": url, "method": method,
                "status":   "ERROR",
                "severity": "INFO",
                "detail":   f"Request failed: {err}",
                "evidence": "",
                "remediation": "",
            }

        if protected:
            passed = status_code in [401, 403]
            return {
                "check":    "no_auth",
                "endpoint": url, "method": method,
                "expected": "401 or 403",
                "actual":   status_code,
                "status":   "PASS" if passed else "FAIL",
                "severity": "INFO" if passed else "HIGH",
                "detail":   (f"Endpoint correctly blocks unauthenticated access ({status_code})"
                             if passed else
                             f"VULNERABILITY: Endpoint accessible without auth (HTTP {status_code})"),
                "evidence": f"GET {url} without Authorization → HTTP {status_code}",
                "remediation": ("" if passed else
                                "Add authentication middleware to this endpoint."),
            }
        else:
            passed = 200 <= status_code < 300
            return {
                "check":    "no_auth",
                "endpoint": url, "method": method,
                "expected": "2xx",
                "actual":   status_code,
                "status":   "PASS" if passed else "FAIL",
                "severity": "INFO" if passed else "LOW",
                "detail":   f"Public endpoint returned HTTP {status_code}",
                "evidence": f"GET {url} → HTTP {status_code}",
                "remediation": "",
            }

    def _test_with_auth(self, ep: dict, token: str, global_headers: dict) -> dict:
        url     = ep["url"]
        method  = ep.get("method", "GET")
        headers = dict(global_headers or {})
        headers["Authorization"] = f"Bearer {token}"

        status_code, err = self._send(method, url, headers)

        if err:
            return {
                "check":    "with_auth",
                "endpoint": url, "method": method,
                "status":   "ERROR", "severity": "INFO",
                "detail":   f"Request failed: {err}",
                "evidence": "", "remediation": "",
            }

        passed = 200 <= status_code < 300
        return {
            "check":    "with_auth",
            "endpoint": url, "method": method,
            "expected": "2xx",
            "actual":   status_code,
            "status":   "PASS" if passed else "FAIL",
            "severity": "INFO" if passed else "MEDIUM",
            "detail":   (f"Valid token accepted (HTTP {status_code})"
                         if passed else
                         f"Valid token rejected (HTTP {status_code}) — check token/permissions"),
            "evidence": f"Authorization: Bearer {token[:8]}... → HTTP {status_code}",
            "remediation": ("" if passed else
                            "Verify the token is valid and the endpoint permissions are correct."),
        }

    def print_results(self, r: dict):
        print(f"\n{'='*65}\nAUTH VALIDATION\n{'='*65}")
        print(f"Endpoints tested: {r['total']} | ✅ {r['passed']} | ❌ {r['failed']}\n")
        for f in r["results"]:
            icon = "✅" if f["status"] == "PASS" else ("⚠️ " if f["status"] == "ERROR" else "❌")
            print(f"{icon} [{f['check'].upper()}] {f['method']} {f['endpoint']}")
            print(f"   {f['detail']}")
            if f.get("remediation"):
                print(f"   Fix: {f['remediation']}")
        print("="*65)


if __name__ == "__main__":
    import sys
    base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000"
    endpoints = [
        {"url": f"{base}/api/v1/status",     "method": "GET", "protected": False},
        {"url": f"{base}/api/v1/messages",   "method": "GET", "protected": True,
         "token": "test_token_123"},
        {"url": f"{base}/api/v1/users/list", "method": "GET", "protected": True},
    ]
    v = AuthenticationValidator()
    v.print_results(v.validate(endpoints))
