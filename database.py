import sqlite3
import json
from datetime import datetime
class SecurityDatabase:
    def __init__(self, db_path="security_audit.db"):
        self.db_path = db_path
        self._init()

    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ─── Schema ───────────────────────────────────────────────────────────────

    def _init(self):
        conn = self._conn()
        c = conn.cursor()

        c.execute("""
            CREATE TABLE IF NOT EXISTS api_profiles (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT UNIQUE NOT NULL,
                base_url    TEXT NOT NULL,
                headers     TEXT DEFAULT '{}',
                auth_token  TEXT DEFAULT '',
                endpoints   TEXT DEFAULT '[]',
                created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )""")

        c.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                profile_name    TEXT DEFAULT '',
                target_url      TEXT NOT NULL,
                scan_date       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                status          TEXT DEFAULT 'in_progress',
                modules_run     TEXT DEFAULT '[]',
                total_checks    INTEGER DEFAULT 0,
                passed_checks   INTEGER DEFAULT 0,
                failed_checks   INTEGER DEFAULT 0,
                risk_score      INTEGER DEFAULT 0
            )""")

        c.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id     INTEGER,
                module      TEXT,
                title       TEXT,
                status      TEXT,
                severity    TEXT,
                endpoint    TEXT DEFAULT '',
                detail      TEXT,
                evidence    TEXT DEFAULT '',
                remediation TEXT DEFAULT '',
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            )""")

        c.execute("""
            CREATE TABLE IF NOT EXISTS rate_limit_results (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id             INTEGER,
                endpoint            TEXT,
                total_requests      INTEGER,
                concurrent_users    INTEGER,
                ramp_up_steps       TEXT DEFAULT '[]',
                responses_200       INTEGER DEFAULT 0,
                responses_429       INTEGER DEFAULT 0,
                responses_other     INTEGER DEFAULT 0,
                rate_limit_detected INTEGER DEFAULT 0,
                first_429_at        INTEGER,
                avg_response_ms     REAL,
                detail              TEXT,
                FOREIGN KEY (scan_id) REFERENCES scans(id)
            )""")

        c.execute("""
            CREATE TABLE IF NOT EXISTS request_logs (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id       INTEGER,
                timestamp     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                method        TEXT,
                url           TEXT,
                status_code   INTEGER,
                response_ms   REAL,
                request_headers  TEXT DEFAULT '{}',
                response_headers TEXT DEFAULT '{}'
            )""")

        conn.commit()
        conn.close()

    # ─── Profiles ─────────────────────────────────────────────────────────────

    def save_profile(self, name, base_url, headers=None, auth_token="", endpoints=None):
        conn = self._conn()
        conn.execute("""
            INSERT INTO api_profiles (name, base_url, headers, auth_token, endpoints, updated_at)
            VALUES (?,?,?,?,?,?)
            ON CONFLICT(name) DO UPDATE SET
                base_url=excluded.base_url,
                headers=excluded.headers,
                auth_token=excluded.auth_token,
                endpoints=excluded.endpoints,
                updated_at=excluded.updated_at
        """, (name,
              base_url,
              json.dumps(headers or {}),
              auth_token,
              json.dumps(endpoints or []),
              datetime.now().isoformat()))
        conn.commit()
        conn.close()

    def load_profile(self, name):
        conn = self._conn()
        row  = conn.execute(
            "SELECT * FROM api_profiles WHERE name=?", (name,)
        ).fetchone()
        conn.close()
        if not row:
            return None
        d = dict(row)
        d["headers"]   = json.loads(d["headers"])
        d["endpoints"] = json.loads(d["endpoints"])
        return d

    def list_profiles(self):
        conn  = self._conn()
        rows  = conn.execute(
            "SELECT * FROM api_profiles ORDER BY updated_at DESC"
        ).fetchall()
        conn.close()
        result = []
        for r in rows:
            d = dict(r)
            d["headers"]   = json.loads(d["headers"])
            d["endpoints"] = json.loads(d["endpoints"])
            result.append(d)
        return result

    def delete_profile(self, name):
        conn = self._conn()
        conn.execute("DELETE FROM api_profiles WHERE name=?", (name,))
        conn.commit()
        conn.close()

    # ─── Scans ────────────────────────────────────────────────────────────────

    def create_scan(self, target_url, profile_name="", modules_run=None):
        conn = self._conn()
        cur  = conn.execute("""
            INSERT INTO scans (target_url, profile_name, modules_run)
            VALUES (?,?,?)
        """, (target_url, profile_name, json.dumps(modules_run or [])))
        scan_id = cur.lastrowid
        conn.commit()
        conn.close()
        return scan_id

    def finish_scan(self, scan_id, total, passed, failed, risk_score=0):
        conn = self._conn()
        conn.execute("""
            UPDATE scans SET status='completed',
                total_checks=?, passed_checks=?, failed_checks=?, risk_score=?
            WHERE id=?
        """, (total, passed, failed, risk_score, scan_id))
        conn.commit()
        conn.close()

    def get_scan(self, scan_id):
        conn = self._conn()
        row  = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row:
            conn.close()
            return None
        d = dict(row)
        d["findings"]            = [dict(r) for r in conn.execute(
            "SELECT * FROM findings WHERE scan_id=?", (scan_id,)).fetchall()]
        d["rate_limit_results"]  = [dict(r) for r in conn.execute(
            "SELECT * FROM rate_limit_results WHERE scan_id=?", (scan_id,)).fetchall()]
        conn.close()
        return d

    def get_all_scans(self):
        conn  = self._conn()
        rows  = conn.execute(
            "SELECT * FROM scans ORDER BY scan_date DESC"
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]

    def delete_scan(self, scan_id):
        """Delete a scan and all its associated data (cascade delete)."""
        conn = self._conn()
        # Delete child rows first (no FK CASCADE in SQLite by default)
        conn.execute("DELETE FROM findings           WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM rate_limit_results WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM request_logs       WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM scans              WHERE id=?",      (scan_id,))
        conn.commit()
        conn.close()

    # ─── Findings ─────────────────────────────────────────────────────────────

    def add_finding(self, scan_id, module, title, status, severity,
                    detail, endpoint="", evidence="", remediation=""):
        conn = self._conn()
        conn.execute("""
            INSERT INTO findings
              (scan_id,module,title,status,severity,endpoint,detail,evidence,remediation)
            VALUES (?,?,?,?,?,?,?,?,?)
        """, (scan_id, module, title, status, severity,
              endpoint, detail, evidence, remediation))
        conn.commit()
        conn.close()

    # ─── Rate Limit Results ───────────────────────────────────────────────────

    def add_rate_limit_result(self, scan_id, endpoint, total_requests,
                              concurrent_users, ramp_up_steps,
                              r200, r429, rother,
                              detected, first_429_at, avg_ms, detail):
        conn = self._conn()
        conn.execute("""
            INSERT INTO rate_limit_results
              (scan_id,endpoint,total_requests,concurrent_users,ramp_up_steps,
               responses_200,responses_429,responses_other,
               rate_limit_detected,first_429_at,avg_response_ms,detail)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, (scan_id, endpoint, total_requests, concurrent_users,
              json.dumps(ramp_up_steps),
              r200, r429, rother,
              int(detected), first_429_at, avg_ms, detail))
        conn.commit()
        conn.close()

    # ─── Request Logs ─────────────────────────────────────────────────────────

    def log_request(self, scan_id, method, url, status_code,
                    response_ms, req_headers=None, resp_headers=None):
        conn = self._conn()
        conn.execute("""
            INSERT INTO request_logs
              (scan_id,method,url,status_code,response_ms,
               request_headers,response_headers)
            VALUES (?,?,?,?,?,?,?)
        """, (scan_id, method, url, status_code, response_ms,
              json.dumps(req_headers or {}),
              json.dumps(resp_headers or {})))
        conn.commit()
        conn.close()
if __name__ == "__main__":
    db = SecurityDatabase()
    print("✅ Database initialised — tables: api_profiles, scans, findings,")
    print("   rate_limit_results, request_logs")
