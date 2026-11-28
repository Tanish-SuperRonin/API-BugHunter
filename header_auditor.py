import requests
import urllib3
import re
from urllib.parse import urlsplit
urllib3.disable_warnings()

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "HIGH",
        "remediation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    },
    "Content-Security-Policy": {
        "severity": "HIGH",
        "remediation": "Add a CSP policy. Minimum: Content-Security-Policy: default-src 'self'"
    },
    "X-Frame-Options": {
        "severity": "MEDIUM",
        "remediation": "Add: X-Frame-Options: DENY  (prevents clickjacking)"
    },
    "X-Content-Type-Options": {
        "severity": "MEDIUM",
        "remediation": "Add: X-Content-Type-Options: nosniff"
    },
    "Referrer-Policy": {
        "severity": "LOW",
        "remediation": "Add: Referrer-Policy: no-referrer-when-downgrade"
    },
    "Permissions-Policy": {
        "severity": "LOW",
        "remediation": "Add: Permissions-Policy: geolocation=(), microphone=()"
    },
}

DISCLOSURE_HEADERS = {
    "Server":               "Reveals server software and version",
    "X-Powered-By":         "Reveals backend framework/language",
    "X-AspNet-Version":     "Reveals ASP.NET version",
    "X-AspNetMvc-Version":  "Reveals ASP.NET MVC version",
    "X-Generator":          "Reveals CMS or generator tool",
    "X-Runtime":            "Reveals Rails/Ruby runtime",
    "X-Drupal-Cache":       "Reveals Drupal CMS",
    "Via":                  "Reveals proxy or CDN infrastructure",
}


class HeaderAuditor:
    def __init__(self, timeout=15):
        self.timeout = timeout

    @staticmethod
    def _header_problem(name, value):
        """Validate security-header values instead of treating presence as safe."""
        value = (value or "").strip()
        lower = value.lower()
        if not value:
            return "header is empty"
        if name == "Strict-Transport-Security" and "max-age=" not in lower:
            return "missing a max-age directive"
        if name == "X-Frame-Options" and lower not in ("deny", "sameorigin"):
            return "must be DENY or SAMEORIGIN"
        if name == "X-Content-Type-Options" and lower != "nosniff":
            return "must be nosniff"
        return None

    def audit(self, url: str, extra_headers: dict = None) -> dict:
        """
        Audit headers of ANY URL.

        Args:
            url:           Full URL to audit (http or https, local or remote)
            extra_headers: Additional request headers (e.g. Authorization)
        """
        try:
            resp = requests.get(
                url,
                headers=extra_headers or {},
                timeout=self.timeout,
                verify=False,
                allow_redirects=True
            )
        except requests.exceptions.RequestException as e:
            return {"success": False, "url": url, "error": str(e), "findings": []}

        headers  = resp.headers
        findings = []

        # ── Security headers ──────────────────────────────────────────────────
        for name, info in SECURITY_HEADERS.items():
            # HSTS is ignored by browsers on HTTP and CSP is usually not
            # meaningful for a JSON-only API response.
            if name == "Strict-Transport-Security" and urlsplit(resp.url).scheme != "https":
                findings.append({"title": "HSTS not applicable over HTTP", "status": "INFO", "severity": "INFO",
                                 "evidence": "HSTS is evaluated only on HTTPS responses", "remediation": ""})
                continue
            if name == "Content-Security-Policy" and "json" in resp.headers.get("Content-Type", "").lower():
                findings.append({"title": "CSP not evaluated for JSON API response", "status": "INFO", "severity": "INFO",
                                 "evidence": "Content-Type is JSON", "remediation": ""})
                continue
            value = headers.get(name)
            if value is None:
                findings.append({
                    "title":       f"Missing security header: {name}",
                    "status":      "FAIL",
                    "severity":    info["severity"],
                    "evidence":    f"Header '{name}' not present in response",
                    "remediation": info["remediation"],
                })
            elif self._header_problem(name, value):
                findings.append({
                    "title": f"Unsafe security header value: {name}",
                    "status": "FAIL", "severity": info["severity"],
                    "evidence": f"{name}: {value} ({self._header_problem(name, value)})",
                    "remediation": info["remediation"],
                })
            else:
                findings.append({
                    "title":       f"Security header present: {name}",
                    "status":      "PASS",
                    "severity":    "INFO",
                    "evidence":    f"{name}: {headers[name]}",
                    "remediation": "",
                })

        # ── Information disclosure ─────────────────────────────────────────────
        for name, desc in DISCLOSURE_HEADERS.items():
            # Product names alone are common proxy metadata. Report only an
            # explicit version, which is actionable fingerprinting evidence.
            if name in headers and re.search(r"[0-9]", headers[name]):
                findings.append({
                    "title":       f"Information disclosure: {name}",
                    "status":      "FAIL",
                    "severity":    "MEDIUM",
                    "evidence":    f"{name}: {headers[name]}",
                    "remediation": f"Remove or sanitise the '{name}' header — {desc}",
                })

        passed = sum(1 for f in findings if f["status"] == "PASS")
        failed = sum(1 for f in findings if f["status"] == "FAIL")

        return {
            "success":      True,
            "url":          url,
            "status_code":  resp.status_code,
            "findings":     findings,
            "total":        len(findings),
            "passed":       passed,
            "failed":       failed,
            "all_headers":  dict(headers),
        }

    def print_results(self, r: dict):
        print(f"\n{'='*65}\nHEADER AUDIT — {r['url']}\n{'='*65}")
        if not r["success"]:
            print(f"❌ Error: {r['error']}")
            return
        print(f"HTTP {r['status_code']} | Checks: {r['total']} | "
              f"✅ {r['passed']} | ❌ {r['failed']}\n")
        for f in r["findings"]:
            icon = "✅" if f["status"] == "PASS" else "❌"
            sev  = f"[{f['severity']}] " if f["severity"] != "INFO" else ""
            print(f"{icon} {sev}{f['title']}")
            if f["status"] == "FAIL":
                print(f"   Evidence:    {f['evidence']}")
                print(f"   Remediation: {f['remediation']}")
        print("="*65)


if __name__ == "__main__":
    import sys
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000/api/v1/status"
    HeaderAuditor().print_results(HeaderAuditor().audit(url))
