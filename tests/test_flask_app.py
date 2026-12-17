"""Flask web route, session management, and JSON API tests.

Run after installing dependencies (`pip install -r requirements.txt`):
    python -m unittest tests/test_flask_app.py -v
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from security import SecurityPolicy


class FakeClock:
    """Controllable clock for deterministic Flask API tests."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.current = start

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> float:
        self.current += seconds
        return self.current


class FlaskAppTests(unittest.TestCase):
    """End-to-end HTTP tests using Flask's test client."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "flask_test.db")
        self.log_path = os.path.join(self.temp_dir.name, "flask_audit.log")
        self.clock = FakeClock()

        self.app = create_app(
            db_path=self.db_path,
            log_file_path=self.log_path,
            policy=SecurityPolicy(
                max_failed_attempts=5,
                lockout_duration_seconds=15 * 60,
                progressive_delays=(0.0, 0.0, 0.0, 0.0, 0.0),
                rate_limit_max_requests=15,
                rate_limit_window_seconds=60,
            ),
            now_fn=self.clock,
            sleep_fn=lambda _: None,
        )
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _login_as(self, username: str, password: str) -> None:
        resp = self.client.post(
            "/api/login",
            json={"username": username, "password": password},
            headers={"X-Forwarded-For": "127.0.0.10"},
        )
        self.assertEqual(resp.status_code, 200)

    def test_pages_and_session_authorization(self) -> None:
        self.assertEqual(self.client.get("/").status_code, 302)
        login_resp = self.client.get("/login")
        self.assertEqual(login_resp.status_code, 200)
        self.assertIn(b"Secure Login Portal", login_resp.data)

        reg_resp = self.client.get("/register")
        self.assertEqual(reg_resp.status_code, 200)
        self.assertIn(b"Create User Account", reg_resp.data)

        # Unauthenticated dashboard access redirects to /login; API returns 401
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(self.client.get("/api/dashboard").status_code, 401)

        # Regular user can open /account, but gets 403 on /dashboard
        self._login_as("alice", "AlicePass123!")
        account_resp = self.client.get("/account")
        self.assertEqual(account_resp.status_code, 200)
        self.assertIn(b"Authenticated User Session", account_resp.data)
        self.assertEqual(self.client.get("/dashboard").status_code, 403)
        self.assertEqual(self.client.get("/api/dashboard").status_code, 403)

        # Logout clears session
        self.assertEqual(self.client.get("/logout").status_code, 302)
        self.assertEqual(self.client.get("/account").status_code, 302)

        # Admin user can access Admin Security Dashboard
        self._login_as("admin", "AdminVault#2026")
        dash_resp = self.client.get("/dashboard")
        self.assertEqual(dash_resp.status_code, 200)
        self.assertIn(b"Admin Security Operations Dashboard", dash_resp.data)

    def test_api_login_success_resets_counter(self) -> None:
        headers = {"X-Forwarded-For": "192.168.1.40"}
        bad = self.client.post(
            "/api/login",
            json={"username": "alice", "password": "wrong"},
            headers=headers,
        )
        self.assertEqual(bad.status_code, 401)
        self.assertEqual(bad.get_json()["failed_attempts"], 1)

        good = self.client.post(
            "/api/login",
            json={"username": "alice", "password": "AlicePass123!"},
            headers=headers,
        )
        self.assertEqual(good.status_code, 200)
        self.assertTrue(good.get_json()["success"])
        self.assertEqual(good.get_json()["failed_attempts"], 0)
        self.assertEqual(good.get_json()["redirect_url"], "/account")

    def test_api_login_lockout_auto_unlock_and_csv_export(self) -> None:
        headers = {"X-Forwarded-For": "198.51.100.24"}

        for attempt in range(1, 6):
            resp = self.client.post(
                "/api/login",
                json={"username": "bob", "password": "wrong"},
                headers=headers,
            )
            data = resp.get_json()
            if attempt < 5:
                self.assertEqual(resp.status_code, 401)
                self.assertFalse(data["is_locked"])
            else:
                self.assertEqual(resp.status_code, 423)
                self.assertTrue(data["is_locked"])

        # Valid password must still be rejected while locked
        blocked = self.client.post(
            "/api/login",
            json={"username": "bob", "password": "BobSecure456!"},
            headers=headers,
        )
        self.assertEqual(blocked.status_code, 423)
        self.assertEqual(blocked.get_json()["code"], "ACCOUNT_LOCKED")

        # Sign in as admin to check dashboard, suspicious IPs, and CSV export
        self._login_as("admin", "AdminVault#2026")
        dash_before = self.client.get("/api/dashboard").get_json()
        self.assertEqual(dash_before["metrics"]["locked_accounts"], 1)
        self.assertGreaterEqual(len(dash_before["suspicious_ips"]), 1)
        self.assertGreater(len(dash_before["activity_stats"]["timeline"]), 0)

        csv_resp = self.client.get("/api/export-logs")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("text/csv", csv_resp.content_type)
        self.assertIn(b"ACCOUNT_LOCKED", csv_resp.data)

        # Advance 15 minutes + 1s and verify dashboard reflects auto-unlock
        self.clock.advance(901)
        dash_after = self.client.get("/api/dashboard").get_json()
        self.assertEqual(dash_after["metrics"]["locked_accounts"], 0)
        bob_row = next(a for a in dash_after["accounts"] if a["username"] == "bob")
        self.assertFalse(bob_row["is_locked"])

    def test_api_rate_limit_returns_429_and_retry_after(self) -> None:
        headers = {"X-Forwarded-For": "203.0.113.55"}
        for i in range(15):
            r = self.client.post(
                "/api/login",
                json={"username": f"user_{i}", "password": "bad"},
                headers=headers,
            )
            self.assertEqual(r.status_code, 401)

        limited = self.client.post(
            "/api/login",
            json={"username": "alice", "password": "AlicePass123!"},
            headers=headers,
        )
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.get_json()["code"], "RATE_LIMITED")
        self.assertIn("Retry-After", limited.headers)

    def test_register_manual_unlock_and_demo_reset(self) -> None:
        reg_resp = self.client.post(
            "/register",
            data={
                "username": "new_learner",
                "password": "StrongPassword!1",
                "confirm_password": "StrongPassword!1",
            },
        )
        self.assertEqual(reg_resp.status_code, 200)
        self.assertIn(b"Registration Successful", reg_resp.data)

        # Lock alice, then admin unlocks manually
        for _ in range(5):
            self.client.post(
                "/api/login",
                json={"username": "alice", "password": "wrong"},
                headers={"X-Forwarded-For": "192.0.2.10"},
            )

        self._login_as("admin", "AdminVault#2026")
        unlock_resp = self.client.post("/api/unlock/alice")
        self.assertEqual(unlock_resp.status_code, 200)
        self.assertTrue(unlock_resp.get_json()["success"])

        reset_resp = self.client.post("/api/demo-reset")
        self.assertEqual(reset_resp.status_code, 200)
        self.assertTrue(reset_resp.get_json()["success"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
