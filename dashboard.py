import json
import urllib3
from flask import Flask, render_template, request, jsonify, redirect, url_for
from database             import SecurityDatabase
from header_auditor       import HeaderAuditor
from auth_validator       import AuthenticationValidator
from rate_limit_validator import RateLimitValidator
from advanced_modules     import (BOLADetector, JWTAnalyser, CORSAuditor,
                                   SensitiveDataDetector, InputFuzzer,
                                   MethodTamperer)
from profile_manager      import ProfileManager

urllib3.disable_warnings()

app = Flask(__name__)

import json as _json
@app.template_filter("from_json")
def from_json_filter(value):
    try:
        return _json.loads(value) if isinstance(value, str) else value
    except Exception:
        return []
db  = SecurityDatabase()
pm  = ProfileManager()
# ─── Helpers ──────────────────────────────────────────────────────────────────

def _headers_from_profile(profile):
    h = dict(profile.get("headers") or {})
    if profile.get("auth_token"):
        h.setdefault("Authorization", f"Bearer {profile['auth_token']}")
    return h
def _run_scan(target_url, profile, modules, rl_config, jwt_token,
              allowed_methods, fuzz_cats, endpoints_override, bola_config=None,
              jwt_validation_url=""):
    """
    Core scan runner called by both the web form and the API endpoint.
    Returns scan_id.
    """
    extra_headers = _headers_from_profile(profile)
    endpoints     = endpoints_override or profile.get("endpoints") or []
    test_url      = (endpoints[0]["url"] if endpoints
                     else target_url.rstrip("/") + "/")

    scan_id = db.create_scan(target_url,
                             profile_name=profile.get("name", ""),
                             modules_run=modules)
    total = passed = failed = 0

    def save(module, findings):
        nonlocal total, passed, failed
        for f in findings:
            db.add_finding(scan_id, module,
                           f.get("title", ""), f.get("status", "FAIL"),
                           f.get("severity", "INFO"),
                           f.get("evidence", ""),
                           endpoint=f.get("endpoint", test_url),
                           remediation=f.get("remediation", ""))
            total  += 1
            if f["status"] == "PASS":   passed += 1
            elif f["status"] == "FAIL": failed += 1

    if "Header Audit" in modules:
        r = HeaderAuditor().audit(test_url, extra_headers=extra_headers)
        for f in r.get("findings", []):
            f["endpoint"] = test_url
        save("HeaderAudit", r.get("findings", []))

    if "Authentication Validation" in modules and endpoints:
        r = AuthenticationValidator().validate(endpoints,
                                               global_headers=extra_headers)
        for item in r.get("results", []):
            db.add_finding(scan_id, "AuthValidation",
                           item["detail"], item["status"],
                           item.get("severity", "INFO"),
                           item.get("evidence", ""),
                           endpoint=item["endpoint"],
                           remediation=item.get("remediation", ""))
            total += 1
            if item["status"] == "PASS":   passed += 1
            elif item["status"] == "FAIL": failed += 1

    if "Rate Limit Testing" in modules:
        rl_url = rl_config.pop("url", test_url)
        r = RateLimitValidator().validate(rl_url, **rl_config,
                                          extra_headers=extra_headers)
        db.add_rate_limit_result(
            scan_id, rl_url,
            r["total_sent"], r["concurrent_users"],
            r["ramp_up_steps"],
            r["responses_200"], r["responses_429"], r["responses_other"],
            r["rate_limit_detected"], r["first_429_at"],
            r["avg_response_ms"], r["detail"])
        total += 1
        if r["rate_limit_detected"]: passed += 1
        else:                        failed += 1

    if "BOLA / IDOR Detection" in modules:
        r = BOLADetector().detect(target_url, extra_headers=extra_headers,
                                  bola_config=bola_config or {}, endpoints=endpoints)
        if not r.get("findings") and r.get("note"):
            r["findings"] = [{
                "status": "INFO", "severity": "INFO", "title": "BOLA test not executed",
                "endpoint": target_url, "evidence": r["note"], "remediation": "",
            }]
        save("BOLA", r.get("findings", []))

    if "JWT Analysis" in modules and jwt_token:
        r = JWTAnalyser().analyse(jwt_token, validation_url=jwt_validation_url,
                                  extra_headers=extra_headers)
        for f in r.get("findings", []):
            f["endpoint"] = "JWT token"
        save("JWT", r.get("findings", []))

    if "CORS Audit" in modules:
        r = CORSAuditor().audit(test_url, extra_headers=extra_headers)
        for f in r.get("findings", []):
            f["endpoint"] = test_url
        save("CORS", r.get("findings", []))

    if "Sensitive Data Exposure" in modules:
        for ep in (endpoints or [{"url": test_url}]):
            r = SensitiveDataDetector().scan(ep["url"],
                                             extra_headers=extra_headers)
            for f in r.get("findings", []):
                f["endpoint"] = ep["url"]
            save("SensitiveData", r.get("findings", []))

    if "Input Fuzzing" in modules:
        for ep in (endpoints or [{"url": test_url, "method": "GET"}]):
            r = InputFuzzer().fuzz(ep["url"],
                                   categories=fuzz_cats or None,
                                   method=ep.get("method", "GET"),
                                   extra_headers=extra_headers)
            for f in r.get("findings", []):
                f["endpoint"] = ep["url"]
            save("InputFuzzer", r.get("findings", []))

    if "HTTP Method Tampering" in modules:
        for ep in (endpoints or [{"url": test_url}]):
            r = MethodTamperer().test(ep["url"],
                                      allowed_methods=allowed_methods or [],
                                      extra_headers=extra_headers)
            for f in r.get("findings", []):
                f["endpoint"] = ep["url"]
            save("MethodTampering", r.get("findings", []))

    risk = min(100, failed * 5)
    db.finish_scan(scan_id, total, passed, failed, risk)
    return scan_id
# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    scans    = db.get_all_scans()
    profiles = pm.list_all()
    return render_template("index.html", scans=scans, profiles=profiles)
@app.route("/profiles", methods=["GET", "POST"])
def profiles():
    if request.method == "POST":
        action = request.form.get("action")

        if action == "save":
            raw_ep  = request.form.get("endpoints", "[]")
            raw_hdr = request.form.get("headers", "{}")
            try:
                eps  = json.loads(raw_ep)
            except Exception:
                eps  = []
            try:
                hdrs = json.loads(raw_hdr)
            except Exception:
                hdrs = {}
            pm.save(
                name       = request.form.get("name", "").strip(),
                base_url   = request.form.get("base_url", "").strip(),
                headers    = hdrs,
                auth_token = request.form.get("auth_token", "").strip(),
                endpoints  = eps,
            )

        elif action == "delete":
            pm.delete(request.form.get("name", ""))

        return redirect(url_for("profiles"))

    all_profiles = pm.list_all()
    return render_template("profiles.html", profiles=all_profiles)
@app.route("/scan", methods=["GET", "POST"])
def scan():
    profiles_list = pm.list_all()

    if request.method == "POST":
        # ── Collect form data ─────────────────────────────────────────────
        profile_name = request.form.get("profile_name", "").strip()
        if profile_name:
            profile = pm.load(profile_name) or {}
        else:
            profile = {}

        # Manual overrides always win over profile
        base_url = (request.form.get("target_url") or
                    profile.get("base_url", "")).strip()
        if not base_url:
            return render_template("scan.html", profiles=profiles_list,
                                   error="Target URL is required.")

        token = (request.form.get("auth_token") or
                 profile.get("auth_token", "")).strip()

        # Build headers
        raw_hdr = request.form.get("custom_headers", "{}").strip()
        try:
            extra_hdrs = json.loads(raw_hdr)
        except Exception:
            extra_hdrs = {}
        if token:
            extra_hdrs.setdefault("Authorization", f"Bearer {token}")
        profile["headers"]    = extra_hdrs
        profile["auth_token"] = token
        profile["name"]       = profile_name

        # Endpoints
        raw_ep = request.form.get("endpoints", "").strip()
        try:
            endpoints = json.loads(raw_ep) if raw_ep else []
        except Exception:
            endpoints = []
        # Inject token into endpoints that don't have one
        for ep in endpoints:
            ep.setdefault("token", token)

        # Modules
        modules = request.form.getlist("modules")
        if not modules:
            modules = ["Header Audit"]

        # Rate limit config
        rl_config = {
            "url":              (request.form.get("rl_url") or base_url).strip(),
            "num_requests":     int(request.form.get("rl_requests",    20)),
            "concurrent_users": int(request.form.get("rl_concurrent",   3)),
            "delay_ms":       float(request.form.get("rl_delay_ms",   100)),
            "time_window_sec":float(request.form.get("rl_window",      60)),
            "rotate_ua":       request.form.get("rl_rotate_ua")  == "on",
            "rotate_ip":       request.form.get("rl_rotate_ip")  == "on",
            "ramp_up":         request.form.get("rl_ramp_up")    == "on",
            "ramp_steps":      int(request.form.get("rl_ramp_steps",   5)),
        }

        jwt_token      = request.form.get("jwt_token", "").strip()
        jwt_validation_url = request.form.get("jwt_validation_url", "").strip()
        allowed_methods = [m.strip().upper()
                           for m in request.form.get("allowed_methods", "").split(",")
                           if m.strip()]
        fuzz_cats      = [c.strip()
                          for c in request.form.get("fuzz_categories", "").split(",")
                          if c.strip()]
        raw_bola = request.form.get("bola_config", "").strip()
        try:
            bola_config = json.loads(raw_bola) if raw_bola else {}
        except Exception:
            bola_config = {}

        scan_id = _run_scan(base_url, profile, modules, rl_config,
                            jwt_token, allowed_methods, fuzz_cats, endpoints, bola_config,
                            jwt_validation_url)
        return redirect(url_for("report", scan_id=scan_id))

    return render_template("scan.html", profiles=profiles_list)
@app.route("/report/<int:scan_id>")
def report(scan_id):
    scan = db.get_scan(scan_id)
    if not scan:
        return "Scan not found", 404

    total   = scan["total_checks"]
    passed  = scan["passed_checks"]
    failed  = scan["failed_checks"]
    rate    = f"{passed/total*100:.1f}%" if total else "0%"
    risk    = scan.get("risk_score", 0)

    if failed == 0:       security_status = "excellent"
    elif risk < 30:       security_status = "good"
    elif risk < 60:       security_status = "warning"
    else:                 security_status = "critical"

    # Group findings by module
    by_module = {}
    for f in scan.get("findings", []):
        by_module.setdefault(f["module"], []).append(f)

    return render_template("report.html",
                           scan=scan,
                           pass_rate=rate,
                           risk_score=risk,
                           security_status=security_status,
                           by_module=by_module,
                           rate_limit_results=scan.get("rate_limit_results", []))
@app.route("/history")
def history():
    scans = db.get_all_scans()
    return render_template("history.html", scans=scans)


@app.route("/scan/<int:scan_id>/delete", methods=["POST"])
def delete_scan(scan_id):
    """Delete a scan and all its findings, then redirect back."""
    db.delete_scan(scan_id)
    # 'next' lets the button specify where to go after deletion
    next_url = request.form.get("next", url_for("history"))
    return redirect(next_url)


# ─── JSON API ─────────────────────────────────────────────────────────────────

@app.route("/api/scan", methods=["POST"])
def api_scan():
    """Programmatic scan endpoint — accepts JSON body."""
    data = request.get_json(silent=True) or {}
    base_url = data.get("base_url") or data.get("target_url")
    if not base_url:
        return jsonify({"error": "base_url required"}), 400

    profile = {
        "name":       data.get("profile_name", ""),
        "headers":    data.get("headers", {}),
        "auth_token": data.get("auth_token", ""),
        "endpoints":  data.get("endpoints", []),
    }
    modules  = data.get("modules", ["Header Audit"])
    rl_cfg   = data.get("rate_limit_config", {
        "url": base_url, "num_requests": 20,
        "concurrent_users": 3, "delay_ms": 100,
        "time_window_sec": 60,
        "rotate_ua": True, "rotate_ip": True,
        "ramp_up": False, "ramp_steps": 5,
    })
    scan_id  = _run_scan(base_url, profile, modules, rl_cfg,
                         data.get("jwt_token", ""),
                         data.get("allowed_methods", []),
                         data.get("fuzz_categories", []),
                         data.get("endpoints", []), data.get("bola_config", {}),
                         data.get("jwt_validation_url", ""))
    scan = db.get_scan(scan_id)
    return jsonify(scan)
@app.route("/api/profiles", methods=["GET"])
def api_profiles():
    return jsonify(pm.list_all())
@app.route("/api/profiles/<name>", methods=["GET"])
def api_profile_get(name):
    p = pm.load(name)
    return jsonify(p) if p else (jsonify({"error": "not found"}), 404)
@app.route("/api/profiles", methods=["POST"])
def api_profile_create():
    data = request.get_json(silent=True) or {}
    pm.save(data["name"], data["base_url"],
            data.get("headers", {}), data.get("auth_token", ""),
            data.get("endpoints", []))
    return jsonify({"status": "saved", "name": data["name"]})
@app.route("/api/profiles/<name>", methods=["DELETE"])
def api_profile_delete(name):
    pm.delete(name)
    return jsonify({"status": "deleted", "name": name})
if __name__ == "__main__":
    print("=" * 60)
    print("API BugHunter — API Security Auditor")
    print("Dashboard: http://127.0.0.1:8080")
    print("=" * 60)
    app.run(debug=True, host="127.0.0.1", port=8080)
