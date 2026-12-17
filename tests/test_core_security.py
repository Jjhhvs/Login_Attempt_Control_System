"""Automated unit and integration tests for core authentication & security controls."""

from __future__ import annotations

import csv
import io
import os
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import database
from authentication import AuthService, hash_password, seed_sample_users, verify_password
from security import SecurityManager, SecurityPolicy, export_audit_logs_csv


class FakeClock:
    """Deterministic controllable clock for testing lockout & rate-limit windows."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.current = start

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> float:
        self.current += seconds
        return self.current


class CoreSecurityTests(unittest.TestCase):
    """Tests auth, wrong passwords, lockout, auto-unlock, rate limit, suspicious IPs & logs."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_security.db")
        self.log_path = os.path.join(self.temp_dir.name, "security_audit.log")
        self.clock = FakeClock()
        self.recorded_sleeps: list[float] = []

        database.init_db(self.db_path)
        seed_sample_users(self.db_path, now_ts=self.clock())

        self.policy = SecurityPolicy(
            max_failed_attempts=5,
            lockout_duration_seconds=15 * 60,
            progressive_delays=(0.0, 1.0, 2.0, 4.0, 8.0),
            rate_limit_max_requests=15,
            rate_limit_window_seconds=60,
        )
        self.security = SecurityManager(
            db_path=self.db_path,
            log_file_path=self.log_path,
            policy=self.policy,
            now_fn=self.clock,
            sleep_fn=self.recorded_sleeps.append,
        )
        self.auth = AuthService(
            db_path=self.db_path,
            security_manager=self.security,
            now_fn=self.clock,
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_password_hashing_and_verification(self) -> None:
        hashed = hash_password("StrongPass#2026", iterations=50_000)
        self.assertTrue(hashed.startswith("pbkdf2:sha256:"))
        self.assertTrue(verify_password("StrongPass#2026", hashed))
        self.assertFalse(verify_password("WrongPass", hashed))

    def test_sample_users_seeded(self) -> None:
        users = {u["username"] for u in database.list_users(self.db_path)}
        self.assertTrue({"alice", "bob", "charlie", "admin"}.issubset(users))

    def test_successful_authentication(self) -> None:
        res = self.auth.authenticate("alice", "AlicePass123!", "192.168.10.5")
        self.assertTrue(res.success)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.code, "LOGIN_SUCCESS")
        self.assertEqual(res.role, "user")

        attempts = database.get_login_attempts(self.db_path, username="alice")
        self.assertEqual(len(attempts), 1)
        self.assertEqual(attempts[0]["success"], 1)
        self.assertEqual(attempts[0]["ip_address"], "192.168.10.5")

    def test_incorrect_password_and_counter_reset(self) -> None:
        ip = "192.168.10.15"
        for i in range(3):
            res = self.auth.authenticate("alice", f"wrong_{i}", ip)
            self.assertFalse(res.success)
            self.assertEqual(res.status_code, 401)
            self.assertEqual(res.code, "INVALID_CREDENTIALS")
            self.assertEqual(res.failed_attempts, i + 1)

        user_before = database.get_user(self.db_path, "alice")
        self.assertEqual(user_before["failed_attempts"], 3)

        ok = self.auth.authenticate("alice", "AlicePass123!", ip)
        self.assertTrue(ok.success)
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.failed_attempts, 0)

        user_after = database.get_user(self.db_path, "alice")
        self.assertEqual(user_after["failed_attempts"], 0)
        ip_entry = database.get_ip_tracking_entry(self.db_path, ip, "alice")
        self.assertEqual(ip_entry["failed_attempts"], 0)
        self.assertEqual(ip_entry["total_attempts"], 4)

    def test_five_failures_lockout_and_prevention_during_lockout(self) -> None:
        ip = "10.10.0.42"
        expected_delays = [0.0, 1.0, 2.0, 4.0, 8.0]

        for attempt in range(1, 6):
            res = self.auth.authenticate("bob", "BadPassword!", ip)
            self.assertFalse(res.success)
            self.assertEqual(res.failed_attempts, attempt)
            self.assertEqual(res.delay_applied, expected_delays[attempt - 1])
            if attempt < 5:
                self.assertEqual(res.status_code, 401)
                self.assertFalse(res.is_locked)
            else:
                self.assertEqual(res.status_code, 423)
                self.assertTrue(res.is_locked)
                self.assertEqual(res.remaining_lock_seconds, 900)

        self.assertEqual(self.recorded_sleeps, [1.0, 2.0, 4.0, 8.0])

        # Even with the CORRECT password, login must be prevented while locked
        self.clock.advance(120)  # 2 minutes later
        blocked = self.auth.authenticate("bob", "BobSecure456!", ip)
        self.assertFalse(blocked.success)
        self.assertEqual(blocked.status_code, 423)
        self.assertEqual(blocked.code, "ACCOUNT_LOCKED")
        self.assertTrue(blocked.is_locked)
        self.assertEqual(blocked.remaining_lock_seconds, 780)

    def test_automatic_unlock_and_successful_login_after_unlock(self) -> None:
        ip = "172.16.0.9"
        for _ in range(5):
            self.auth.authenticate("charlie", "Wrong!", ip)

        locked_user = database.get_user(self.db_path, "charlie")
        self.assertEqual(locked_user["is_locked"], 1)

        # Advance clock past the 15-minute (900s) lockout window
        self.clock.advance(901)

        # Login with valid credentials should automatically unlock and succeed
        unlocked_login = self.auth.authenticate("charlie", "CharlieNet789!", ip)
        self.assertTrue(unlocked_login.success)
        self.assertEqual(unlocked_login.status_code, 200)
        self.assertEqual(unlocked_login.code, "LOGIN_SUCCESS")

        user_after = database.get_user(self.db_path, "charlie")
        self.assertEqual(user_after["is_locked"], 0)
        self.assertEqual(user_after["failed_attempts"], 0)

        unlock_logs = database.get_audit_logs(self.db_path, event_type="ACCOUNT_UNLOCKED")
        self.assertEqual(len(unlock_logs), 1)
        self.assertEqual(unlock_logs[0]["username"], "charlie")

    def test_rate_limiting_blocks_excessive_requests(self) -> None:
        ip = "203.0.113.77"
        for i in range(15):
            res = self.auth.authenticate(f"unknown_user_{i}", "bad", ip)
            self.assertEqual(res.status_code, 401)

        # 16th request inside 60s window must be rate-limited (HTTP 429)
        limited = self.auth.authenticate("alice", "AlicePass123!", ip)
        self.assertFalse(limited.success)
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.code, "RATE_LIMITED")
        self.assertGreater(limited.retry_after_seconds, 0)

        # After sliding window expires, requests are allowed again
        self.clock.advance(61)
        allowed_again = self.auth.authenticate("alice", "AlicePass123!", ip)
        self.assertTrue(allowed_again.success)

    def test_suspicious_ip_detection_and_activity_stats(self) -> None:
        attacker_ip = "198.51.100.88"
        self.auth.authenticate("alice", "bad1", attacker_ip)
        self.auth.authenticate("bob", "bad2", attacker_ip)
        self.auth.authenticate("charlie", "bad3", attacker_ip)

        suspicious = database.list_suspicious_ips(self.db_path)
        self.assertEqual(len(suspicious), 1)
        self.assertEqual(suspicious[0]["ip_address"], attacker_ip)
        self.assertGreaterEqual(suspicious[0]["risk_score"], 50)
        self.assertIn("Targeted 3 distinct accounts", suspicious[0]["reasons"])

        susp_logs = database.get_audit_logs(self.db_path, event_type="SUSPICIOUS_ACTIVITY")
        self.assertGreaterEqual(len(susp_logs), 1)

        stats = database.get_login_activity_statistics(self.db_path)
        self.assertEqual(stats["total_recorded"], 3)
        self.assertEqual(stats["failed_count"], 3)
        self.assertGreater(len(stats["timeline"]), 0)

    def test_audit_log_generation_and_csv_export(self) -> None:
        ip = "192.168.1.100"
        self.auth.authenticate("alice", "wrong", ip)
        self.auth.authenticate("alice", "AlicePass123!", ip)
        for _ in range(5):
            self.auth.authenticate("bob", "wrong", ip)

        metrics = database.get_dashboard_metrics(self.db_path)
        self.assertEqual(metrics["total_attempts"], 7)
        self.assertEqual(metrics["successful_logins"], 1)
        self.assertEqual(metrics["failed_attempts"], 6)
        self.assertEqual(metrics["locked_accounts"], 1)
        self.assertEqual(metrics["lockout_events"], 1)

        self.assertTrue(os.path.exists(self.log_path))
        with open(self.log_path, "r", encoding="utf-8") as fh:
            log_text = fh.read()
        self.assertIn("[FAILED_LOGIN]", log_text)
        self.assertIn("[LOGIN_SUCCESS]", log_text)
        self.assertIn("[ACCOUNT_LOCKED]", log_text)
        self.assertIn("ip=192.168.1.100", log_text)

        csv_text = export_audit_logs_csv(self.db_path)
        rows = list(csv.reader(io.StringIO(csv_text)))
        self.assertGreater(len(rows), 7)
        self.assertEqual(
            rows[0],
            ["ID", "Timestamp", "Event Type", "Username", "IP Address", "Status", "Details"],
        )

    def test_user_registration(self) -> None:
        bad = self.auth.register_user("ab", "short", "127.0.0.1")
        self.assertFalse(bad.success)
        self.assertEqual(bad.status_code, 400)

        ok = self.auth.register_user("student01", "SecureStudent#1", "127.0.0.1")
        self.assertTrue(ok.success)
        self.assertEqual(ok.status_code, 201)

        dup = self.auth.register_user("student01", "SecureStudent#1", "127.0.0.1")
        self.assertFalse(dup.success)
        self.assertEqual(dup.status_code, 409)

        auth_ok = self.auth.authenticate("student01", "SecureStudent#1", "127.0.0.1")
        self.assertTrue(auth_ok.success)

    def test_refresh_expired_locks_and_manual_unlock(self) -> None:
        ip = "192.168.50.10"
        for _ in range(5):
            self.auth.authenticate("alice", "bad_pass", ip)

        self.assertEqual(database.get_user(self.db_path, "alice")["is_locked"], 1)
        self.clock.advance(900)

        unlocked_users = self.security.refresh_expired_locks(now_ts=self.clock())
        self.assertIn("alice", unlocked_users)

        alice = database.get_user(self.db_path, "alice")
        self.assertEqual(alice["is_locked"], 0)
        self.assertEqual(alice["failed_attempts"], 0)

        # Now lock bob and manually unlock
        for _ in range(5):
            self.auth.authenticate("bob", "bad_pass", ip)
        self.assertEqual(database.get_user(self.db_path, "bob")["is_locked"], 1)
        self.assertTrue(self.security.manual_unlock_user("bob", "admin", ip))
        self.assertEqual(database.get_user(self.db_path, "bob")["is_locked"], 0)

    def test_missing_credentials_returns_400(self) -> None:
        res = self.auth.authenticate("", "", "127.0.0.1")
        self.assertFalse(res.success)
        self.assertEqual(res.status_code, 400)
        self.assertEqual(res.code, "MISSING_CREDENTIALS")


if __name__ == "__main__":
    unittest.main(verbosity=2)
