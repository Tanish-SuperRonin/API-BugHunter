import sys
import urllib3
from datetime import datetime
from database          import SecurityDatabase
from header_auditor    import HeaderAuditor
from auth_validator    import AuthenticationValidator
from rate_limit_validator import RateLimitValidator
from advanced_modules  import (BOLADetector, JWTAnalyser, CORSAuditor,
                                SensitiveDataDetector, InputFuzzer,
                                MethodTamperer, print_module_result)
from profile_manager   import ProfileManager

urllib3.disable_warnings()
class SecurityScanner:

    MODULES = {
        "1": "Header Audit",
        "2": "Authentication Validation",
        "3": "Rate Limit Testing",
        "4": "BOLA / IDOR Detection",
        "5": "JWT Analysis",
        "6": "CORS Audit",
        "7": "Sensitive Data Exposure",
        "8": "Input Fuzzing",
        "9": "HTTP Method Tampering",
    }

    def __init__(self):
        self.db      = SecurityDatabase()
        self.pm      = ProfileManager()

    # ── Entry point ───────────────────────────────────────────────────────────

    def run_interactive(self):
        print("\n" + "="*65)
        print("  API SECURITY AUDITOR")
        print("="*65)

        config = self._get_config()
        if not config:
            return

        modules = self._pick_modules()
        scan_id = self.db.create_scan(
            config["base_url"],
            profile_name=config.get("profile_name", ""),
            modules_run=modules
        )

        print(f"\n🚀 Scan #{scan_id} started — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"   Target : {config['base_url']}")
        print(f"   Modules: {', '.join(modules)}\n")

        total = passed = failed = 0

        for mod in modules:
            t, p, f = self._run_module(mod, config, scan_id)
            total += t; passed += p; failed += f

        # Risk score: every HIGH=3, MEDIUM=2, LOW=1
        risk = min(100, failed * 5)
        self.db.finish_scan(scan_id, total, passed, failed, risk)

        self._print_summary(scan_id, total, passed, failed, risk)

    # ── Config gathering ──────────────────────────────────────────────────────

    def _get_config(self) -> dict | None:
        print("\nHow do you want to configure the scan?")
        print("  1. Enter API details manually")
        print("  2. Load a saved profile")
        print("  3. Manage profiles (create / list / delete)")
        choice = input("\nChoice [1/2/3]: ").strip()

        if choice == "3":
            self._manage_profiles()
            return self._get_config()

        if choice == "2":
            self.pm.list_all()
            name    = input("\nProfile name to load: ").strip()
            profile = self.pm.load(name)
            if not profile:
                return None
            profile["profile_name"] = name
            print(f"\n✅ Loaded profile '{name}' — {profile['base_url']}")
            return profile

        # Manual entry
        config = {}
        config["base_url"]   = input("\nBase URL (e.g. https://api.example.com): ").strip()
        config["auth_token"] = input("Bearer token (leave blank if none): ").strip()

        # Custom headers
        config["headers"] = {}
        if config["auth_token"]:
            config["headers"]["Authorization"] = f"Bearer {config['auth_token']}"
        print("Extra headers — KEY=VALUE, blank to skip:")
        while True:
            line = input("  Header: ").strip()
            if not line: break
            if "=" in line:
                k, v = line.split("=", 1)
                config["headers"][k.strip()] = v.strip()

        # Endpoints
        config["endpoints"] = []
        print("\nEndpoints — METHOD /path [protected=true/false], blank to stop:")
        while True:
            line = input("  Endpoint: ").strip()
            if not line: break
            parts = line.split()
            if len(parts) < 2: continue
            method, path = parts[0].upper(), parts[1]
            full_url  = config["base_url"].rstrip("/") + "/" + path.lstrip("/")
            protected = True
            for p in parts[2:]:
                if "protected" in p.lower():
                    protected = "true" in p.lower()
            config["endpoints"].append({
                "url": full_url, "method": method,
                "protected": protected, "token": config["auth_token"]
            })

        # JWT token for analysis
        config["jwt_token"] = input("\nJWT token to analyse (leave blank to skip): ").strip()

        # Offer to save
        save = input("\nSave this as a profile? [y/N]: ").strip().lower()
        if save == "y":
            pname = input("Profile name: ").strip()
            self.pm.save(pname, config["base_url"],
                         config["headers"], config["auth_token"],
                         config["endpoints"])

        config["profile_name"] = ""
        return config

    # ── Module selection ──────────────────────────────────────────────────────

    def _pick_modules(self) -> list:
        print("\nSelect modules to run:")
        for k, v in self.MODULES.items():
            print(f"  {k}. {v}")
        print("  A. All modules")
        choice = input("\nEnter numbers separated by commas [A]: ").strip().upper()

        if not choice or choice == "A":
            return list(self.MODULES.values())

        selected = []
        for c in choice.split(","):
            c = c.strip()
            if c in self.MODULES:
                selected.append(self.MODULES[c])
        return selected or list(self.MODULES.values())

    # ── Dispatch ──────────────────────────────────────────────────────────────

    def _run_module(self, module: str, cfg: dict, scan_id: int):
        base      = cfg["base_url"]
        headers   = cfg.get("headers", {})
        token     = cfg.get("auth_token", "")
        endpoints = cfg.get("endpoints", [])

        # Choose a reasonable test URL
        test_url = (endpoints[0]["url"] if endpoints
                    else base.rstrip("/") + "/")

        print(f"\n{'─'*65}")
        print(f"▶  {module}")
        print(f"{'─'*65}")

        total = passed = failed = 0

        if module == "Header Audit":
            r = HeaderAuditor().audit(test_url, extra_headers=headers)
            for f in r.get("findings", []):
                self.db.add_finding(scan_id, "HeaderAudit",
                    f["title"], f["status"], f["severity"],
                    f.get("evidence",""), endpoint=test_url,
                    remediation=f.get("remediation",""))
            total, passed, failed = r["total"], r["passed"], r["failed"]
            HeaderAuditor().print_results(r)

        elif module == "Authentication Validation":
            if not endpoints:
                print("  ⚠️  No endpoints configured — skipping")
                return 0, 0, 0
            r = AuthenticationValidator().validate(endpoints, global_headers=headers)
            for f in r.get("results", []):
                self.db.add_finding(scan_id, "AuthValidation",
                    f["detail"], f["status"], f.get("severity","INFO"),
                    f.get("evidence",""), endpoint=f["endpoint"],
                    remediation=f.get("remediation",""))
            total, passed, failed = r["total"], r["passed"], r["failed"]

        elif module == "Rate Limit Testing":
            url = self._pick_rate_url(test_url)
            cfg_rl = self._rate_limit_config()
            r = RateLimitValidator().validate(url, **cfg_rl, extra_headers=headers)
            self.db.add_rate_limit_result(
                scan_id, url,
                r["total_sent"], r["concurrent_users"],
                r["ramp_up_steps"],
                r["responses_200"], r["responses_429"], r["responses_other"],
                r["rate_limit_detected"], r["first_429_at"],
                r["avg_response_ms"], r["detail"]
            )
            total = 1
            passed = 1 if r["rate_limit_detected"] else 0
            failed = 1 - passed

        elif module == "BOLA / IDOR Detection":
            for ep in (endpoints or [{"url": test_url}]):
                r = BOLADetector().detect(ep["url"], token=token,
                                          extra_headers=headers)
                for f in r.get("findings", []):
                    self.db.add_finding(scan_id, "BOLA",
                        f["title"], f["status"], f["severity"],
                        f.get("evidence",""), endpoint=ep["url"],
                        remediation=f.get("remediation",""))
                total  += r["total"]
                passed += r["passed"]
                failed += r["failed"]
                print_module_result(r)

        elif module == "JWT Analysis":
            jwt = cfg.get("jwt_token", "")
            if not jwt:
                jwt = input("  Paste JWT token: ").strip()
            if jwt:
                r = JWTAnalyser().analyse(jwt)
                for f in r.get("findings", []):
                    self.db.add_finding(scan_id, "JWT",
                        f["title"], f["status"], f["severity"],
                        f.get("evidence",""), endpoint="JWT token",
                        remediation=f.get("remediation",""))
                total, passed, failed = r["total"], r["passed"], r["failed"]
                print_module_result(r)
            else:
                print("  ⚠️  No JWT provided — skipping")

        elif module == "CORS Audit":
            r = CORSAuditor().audit(test_url, extra_headers=headers)
            for f in r.get("findings", []):
                self.db.add_finding(scan_id, "CORS",
                    f["title"], f["status"], f["severity"],
                    f.get("evidence",""), endpoint=test_url,
                    remediation=f.get("remediation",""))
            total, passed, failed = r["total"], r["passed"], r["failed"]
            print_module_result(r)

        elif module == "Sensitive Data Exposure":
            for ep in (endpoints or [{"url": test_url}]):
                r = SensitiveDataDetector().scan(ep["url"], extra_headers=headers)
                for f in r.get("findings", []):
                    self.db.add_finding(scan_id, "SensitiveData",
                        f["title"], f["status"], f["severity"],
                        f.get("evidence",""), endpoint=ep["url"],
                        remediation=f.get("remediation",""))
                total  += r["total"]
                passed += r["passed"]
                failed += r["failed"]
                print_module_result(r)

        elif module == "Input Fuzzing":
            cats = self._pick_fuzz_categories()
            for ep in (endpoints or [{"url": test_url, "method": "GET"}]):
                r = InputFuzzer().fuzz(ep["url"],
                                       categories=cats,
                                       method=ep.get("method","GET"),
                                       extra_headers=headers)
                for f in r.get("findings", []):
                    self.db.add_finding(scan_id, "InputFuzzer",
                        f["title"], f["status"], f["severity"],
                        f.get("evidence",""), endpoint=ep["url"],
                        remediation=f.get("remediation",""))
                total  += r["total"]
                passed += r["passed"]
                failed += r["failed"]
                print_module_result(r)

        elif module == "HTTP Method Tampering":
            allowed = input(
                "  Allowed HTTP methods (comma-separated, e.g. GET,POST): "
            ).strip().upper().split(",")
            for ep in (endpoints or [{"url": test_url}]):
                r = MethodTamperer().test(ep["url"],
                                          allowed_methods=allowed,
                                          extra_headers=headers)
                for f in r.get("findings", []):
                    self.db.add_finding(scan_id, "MethodTampering",
                        f["title"], f["status"], f["severity"],
                        f.get("evidence",""), endpoint=ep["url"],
                        remediation=f.get("remediation",""))
                total  += r["total"]
                passed += r["passed"]
                failed += r["failed"]
                print_module_result(r)

        return total, passed, failed

    # ── Rate limit config wizard ──────────────────────────────────────────────

    def _pick_rate_url(self, default: str) -> str:
        url = input(f"  Endpoint URL to rate-test [{default}]: ").strip()
        return url or default

    def _rate_limit_config(self) -> dict:
        print("\n  Rate Limit Configuration:")
        try:
            num  = int(input("  Total requests      [50]:  ").strip() or 50)
        except ValueError:
            num  = 50
        try:
            conc = int(input("  Concurrent users    [5]:   ").strip() or 5)
        except ValueError:
            conc = 5
        try:
            dms  = float(input("  Delay between req ms[100]: ").strip() or 100)
        except ValueError:
            dms  = 100
        try:
            win  = float(input("  Time window (sec)   [60]:  ").strip() or 60)
        except ValueError:
            win  = 60
        ramp_in  = input("  Ramp-up mode?      [y/N]: ").strip().lower()
        ramp     = ramp_in == "y"
        steps    = 5
        if ramp:
            try:
                steps = int(input("  Ramp-up steps      [5]:   ").strip() or 5)
            except ValueError:
                steps = 5
        ua = input("  Rotate User-Agents? [Y/n]: ").strip().lower() != "n"
        ip = input("  Rotate IPs (X-Forwarded-For)? [Y/n]: ").strip().lower() != "n"

        return dict(num_requests=num, concurrent_users=conc,
                    delay_ms=dms, time_window_sec=win,
                    rotate_ua=ua, rotate_ip=ip,
                    ramp_up=ramp, ramp_steps=steps)

    def _pick_fuzz_categories(self) -> list:
        from advanced_modules import FUZZ_PAYLOADS
        cats = list(FUZZ_PAYLOADS.keys())
        print(f"\n  Fuzz categories: {', '.join(cats)}")
        sel = input("  Categories to test (comma-sep, blank=all): ").strip()
        if not sel:
            return cats
        chosen = [c.strip() for c in sel.split(",") if c.strip() in cats]
        return chosen or cats

    # ── Profile management sub-menu ───────────────────────────────────────────

    def _manage_profiles(self):
        print("\n── Profile Manager ──")
        print("  1. List profiles")
        print("  2. Create new profile")
        print("  3. Delete a profile")
        print("  4. Export profile to JSON")
        print("  5. Import profile from JSON")
        c = input("Choice: ").strip()
        if c == "1": self.pm.list_all()
        elif c == "2":
            from profile_manager import interactive_create
            interactive_create()
        elif c == "3":
            self.pm.list_all()
            self.pm.delete(input("Profile name to delete: ").strip())
        elif c == "4":
            self.pm.export_json(input("Profile name: ").strip())
        elif c == "5":
            self.pm.import_json(input("JSON file path: ").strip())

    # ── Summary ───────────────────────────────────────────────────────────────

    def _print_summary(self, scan_id, total, passed, failed, risk):
        rate = f"{passed/total*100:.1f}%" if total else "N/A"
        print("\n" + "="*65)
        print("SCAN COMPLETE")
        print("="*65)
        print(f"  Scan ID     : #{scan_id}")
        print(f"  Total checks: {total}")
        print(f"  ✅ Passed   : {passed}")
        print(f"  ❌ Failed   : {failed}")
        print(f"  Pass rate   : {rate}")
        print(f"  Risk score  : {risk}/100")
        if failed == 0:
            print("\n  ✅ Excellent — no issues found.")
        elif risk < 30:
            print(f"\n  🟡 Low risk — {failed} minor issue(s).")
        elif risk < 60:
            print(f"\n  🟠 Medium risk — review findings.")
        else:
            print(f"\n  🔴 High risk — {failed} issue(s) need attention.")
        print("="*65)
        print(f"\nResults stored in database — view via dashboard or:")
        print(f"  python3 security_scanner.py  (to run another scan)")
if __name__ == "__main__":
    SecurityScanner().run_interactive()
