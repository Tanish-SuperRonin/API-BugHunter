import time
import random
import threading
import requests
import urllib3
urllib3.disable_warnings()

# ── User-Agent pool (simulates multiple clients) ───────────────────────────────
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_1) AppleWebKit/605.1.15 Safari/605.1",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15",
    "PostmanRuntime/7.36.0",
    "python-requests/2.31.0",
    "curl/8.1.2",
    "Apache-HttpClient/4.5.14",
    "okhttp/4.11.0",
    "axios/1.6.0",
]

# Fake IPs for X-Forwarded-For rotation (simulates distributed clients)
FAKE_IPS = [
    f"203.0.{b}.{c}" for b in range(10, 25) for c in range(1, 16)
]


class RateLimitValidator:
    def __init__(self, timeout=10):
        self.timeout = timeout
        self._lock   = threading.Lock()

    # ─────────────────────────────────────────────────────────────────────────
    # Public API
    # ─────────────────────────────────────────────────────────────────────────

    def validate(self,
                 url: str,
                 num_requests: int       = 20,
                 concurrent_users: int   = 1,
                 delay_ms: float         = 100,
                 time_window_sec: float  = 60,
                 rotate_ua: bool         = True,
                 rotate_ip: bool         = True,
                 ramp_up: bool           = False,
                 ramp_steps: int         = 5,
                 extra_headers: dict     = None) -> dict:
        """
        Full rate-limit validation.

        Args:
            url              Target endpoint (any URL)
            num_requests     Total requests to send
            concurrent_users Parallel threads (simulates N simultaneous users)
            delay_ms         Delay between requests per thread (ms)
            time_window_sec  Max test duration (safety cap)
            rotate_ua        Rotate User-Agent strings across requests
            rotate_ip        Rotate X-Forwarded-For headers (simulate diff IPs)
            ramp_up          Gradually increase concurrency (ramp-up test)
            ramp_steps       Number of ramp-up stages
            extra_headers    Additional headers (Authorization etc.)
        """
        print(f"\n{'─'*65}")
        print(f"Rate Limit Validator — {url}")
        print(f"  Requests: {num_requests} | Threads: {concurrent_users} | "
              f"Delay: {delay_ms}ms | Ramp-up: {ramp_up}")
        print(f"{'─'*65}")

        if ramp_up:
            return self._ramp_up_test(url, num_requests, ramp_steps,
                                      delay_ms, rotate_ua, rotate_ip,
                                      extra_headers, time_window_sec)
        else:
            return self._concurrent_test(url, num_requests, concurrent_users,
                                         delay_ms, rotate_ua, rotate_ip,
                                         extra_headers, time_window_sec)

    # ─────────────────────────────────────────────────────────────────────────
    # Concurrent (fixed load) test
    # ─────────────────────────────────────────────────────────────────────────

    def _concurrent_test(self, url, num_requests, concurrent_users,
                         delay_ms, rotate_ua, rotate_ip,
                         extra_headers, time_window_sec):
        counters  = {"2xx": 0, "429": 0, "other": 0,
                     "first_429": None, "req_num": 0}
        timings   = []
        start_all = time.time()

        users = max(1, concurrent_users)
        base_per_thread = num_requests // users
        remainder = num_requests % users

        def worker(thread_id):
            requests_for_thread = base_per_thread + (1 if thread_id < remainder else 0)
            for i in range(requests_for_thread):
                if time.time() - start_all > time_window_sec:
                    break
                headers = self._build_headers(rotate_ua, rotate_ip, extra_headers)
                t0      = time.time()
                try:
                    resp = requests.get(url, headers=headers,
                                        timeout=self.timeout, verify=False)
                    ms   = (time.time() - t0) * 1000
                    code = resp.status_code
                except Exception:
                    code, ms = 0, 0

                with self._lock:
                    counters["req_num"] += 1
                    n = counters["req_num"]
                    if 200 <= code < 300:
                        counters["2xx"] += 1
                    elif code == 429:
                        counters["429"] += 1
                        if counters["first_429"] is None:
                            counters["first_429"] = n
                    else:
                        counters["other"] += 1
                    timings.append(ms)

                icon = "✅" if 200 <= code < 300 else ("⚠️ " if code == 429 else "❌")
                print(f"  [T{thread_id}] Req {i+1}: {icon} HTTP {code} ({ms:.0f}ms)")

                if delay_ms > 0:
                    time.sleep(delay_ms / 1000)

        threads = [threading.Thread(target=worker, args=(t,))
                   for t in range(concurrent_users)]
        for th in threads: th.start()
        for th in threads: th.join()

        return self._build_result(url, counters, timings, num_requests,
                                  concurrent_users, [], delay_ms)

    # ─────────────────────────────────────────────────────────────────────────
    # Ramp-up test: start with 1 user, increase to N
    # ─────────────────────────────────────────────────────────────────────────

    def _ramp_up_test(self, url, num_requests, ramp_steps,
                      delay_ms, rotate_ua, rotate_ip,
                      extra_headers, time_window_sec):
        """
        Stage 0: 1 thread  × (num_requests // ramp_steps) requests
        Stage 1: 2 threads × …
        …
        Stage N: ramp_steps threads × …
        """
        ramp_log  = []
        counters  = {"2xx": 0, "429": 0, "other": 0,
                     "first_429": None, "req_num": 0}
        timings   = []
        start_all = time.time()
        reqs_per  = max(1, num_requests // ramp_steps)

        for step in range(1, ramp_steps + 1):
            threads_now = step
            print(f"\n  ── Ramp step {step}/{ramp_steps} "
                  f"({threads_now} concurrent user(s), {reqs_per} req each) ──")

            step_429  = 0
            step_done = [0]

            def worker(tid, step_429=step_429):
                for i in range(reqs_per):
                    if time.time() - start_all > time_window_sec:
                        break
                    headers = self._build_headers(rotate_ua, rotate_ip, extra_headers)
                    t0 = time.time()
                    try:
                        resp = requests.get(url, headers=headers,
                                            timeout=self.timeout, verify=False)
                        ms   = (time.time() - t0) * 1000
                        code = resp.status_code
                    except Exception:
                        code, ms = 0, 0

                    with self._lock:
                        counters["req_num"] += 1
                        n = counters["req_num"]
                        if 200 <= code < 300:
                            counters["2xx"] += 1
                        elif code == 429:
                            counters["429"] += 1
                            step_done[0] += 1
                            if counters["first_429"] is None:
                                counters["first_429"] = n
                        else:
                            counters["other"] += 1
                        timings.append(ms)

                    icon = "✅" if 200 <= code < 300 else ("⚠️ " if code == 429 else "❌")
                    print(f"    [T{tid}] Req {i+1}: {icon} HTTP {code} ({ms:.0f}ms)")

                    if delay_ms > 0:
                        time.sleep(delay_ms / 1000)

            ths = [threading.Thread(target=worker, args=(t,))
                   for t in range(threads_now)]
            for th in ths: th.start()
            for th in ths: th.join()

            ramp_log.append({
                "step":         step,
                "threads":      threads_now,
                "requests":     threads_now * reqs_per,
                "429s_in_step": step_done[0],
                "limited":      step_done[0] > 0,
            })

            # Cool-down between steps
            time.sleep(1)

        return self._build_result(url, counters, timings, num_requests,
                                  ramp_steps, ramp_log, delay_ms)

    # ─────────────────────────────────────────────────────────────────────────
    # Helpers
    # ─────────────────────────────────────────────────────────────────────────

    def _build_headers(self, rotate_ua, rotate_ip, extra):
        h = dict(extra or {})
        if rotate_ua:
            h["User-Agent"] = random.choice(USER_AGENTS)
        if rotate_ip:
            h["X-Forwarded-For"]  = random.choice(FAKE_IPS)
            h["X-Real-IP"]        = random.choice(FAKE_IPS)
        return h

    def _build_result(self, url, counters, timings,
                      total_req, concurrent, ramp_log, delay_ms):
        detected   = counters["429"] > 0
        first_429  = counters["first_429"]
        avg_ms     = sum(timings) / len(timings) if timings else 0

        if detected:
            status = "PASS"
            detail = (f"Rate limiting detected — first HTTP 429 at "
                      f"request #{first_429} out of {counters['req_num']}")
        else:
            status = "FAIL"
            detail = (f"No rate limiting detected — {counters['2xx']} successful 2xx, "
                      f"{counters['other']} other/non-2xx, and 0 HTTP 429 responses "
                      f"out of {counters['req_num']} requests.")

        result = {
            "url":              url,
            "status":           status,
            "severity":         "INFO" if detected else "MEDIUM",
            "detail":           detail,
            "total_sent":       counters["req_num"],
            "concurrent_users": concurrent,
            "responses_200":    counters["2xx"],
            "responses_429":    counters["429"],
            "responses_other":  counters["other"],
            "rate_limit_detected": detected,
            "first_429_at":     first_429,
            "avg_response_ms":  round(avg_ms, 1),
            "ramp_up_steps":    ramp_log,
        }

        self._print_result(result)
        return result

    def _print_result(self, r):
        print(f"\n{'='*65}")
        print(f"RATE LIMIT RESULT — {r['url']}")
        print(f"{'='*65}")
        print(f"  Total sent      : {r['total_sent']}")
        print(f"  Concurrent users: {r['concurrent_users']}")
        print(f"  HTTP 2xx (ok)   : {r['responses_200']}")
        print(f"  HTTP 429 (limit): {r['responses_429']}")
        print(f"  Other errors    : {r['responses_other']}")
        print(f"  Avg response    : {r['avg_response_ms']} ms")
        if r["rate_limit_detected"]:
            print(f"\n  ✅ PASS — Rate limiting active (first 429 at req #{r['first_429_at']})")
        else:
            print(f"\n  ❌ FAIL — No rate limiting detected")
            print(f"     Recommendation: Implement request throttling / rate limiting.")
        if r["ramp_up_steps"]:
            print(f"\n  Ramp-up log:")
            for s in r["ramp_up_steps"]:
                icon = "⚠️ " if s["limited"] else "✅"
                print(f"    {icon} Step {s['step']}: "
                      f"{s['threads']} thread(s), "
                      f"{s['requests']} reqs, "
                      f"{s['429s_in_step']} × 429")
        print("="*65)


if __name__ == "__main__":
    import sys
    url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:5000/api/v1/status"
    v   = RateLimitValidator()

    print("Test 1: Flat load (20 req, 3 threads)")
    v.validate(url, num_requests=20, concurrent_users=3, delay_ms=50)

    print("\nTest 2: Ramp-up (30 req, 5 stages)")
    v.validate(url, num_requests=30, ramp_up=True, ramp_steps=5, delay_ms=50)
