"""Educational simulation script that exercises all defense controls and generates sample logs.

Simulates:
1. Sample account creation (alice, bob, charlie, admin)
2. Failed login attempts followed by successful login (counter reset)
3. Five consecutive failed login attempts triggering a 15-minute account lockout
4. Blocked login attempt during lockout (even with valid password)
5. Automatic account unlocking after 15 minutes + successful login
6. Multi-account probing & excessive request rate limiting (suspicious IP detection)

Outputs:
- logs/security_audit.log
- logs/sample_audit_logs.csv
- logs/sample_test_results.txt
"""

from __future__ import annotations

import os
import sys
import tempfile

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import database
from authentication import AuthService, seed_sample_users
from security import (
    SecurityManager,
    SecurityPolicy,
    export_audit_logs_csv,
    format_timestamp,
)


class SimulationClock:
    """Controllable simulation clock starting at a realistic timestamp."""

    def __init__(self, start: float = 1_765_890_000.0) -> None:
        self.current = start

    def __call__(self) -> float:
        return self.current

    def advance(self, seconds: float) -> float:
        self.current += seconds
        return self.current


def run_simulation() -> tuple[str, str, str]:
    """Run all educational scenarios and write sample audit logs, CSV, and test results."""
    logs_dir = os.path.join(PROJECT_ROOT, "logs")
    os.makedirs(logs_dir, exist_ok=True)

    audit_log_path = os.path.join(logs_dir, "security_audit.log")
    csv_log_path = os.path.join(logs_dir, "sample_audit_logs.csv")
    results_path = os.path.join(logs_dir, "sample_test_results.txt")

    if os.path.exists(audit_log_path):
        os.remove(audit_log_path)

    with tempfile.TemporaryDirectory() as tmp_dir:
        sim_db = os.path.join(tmp_dir, "simulation.db")
        clock = SimulationClock()
        recorded_delays: list[float] = []

        database.init_db(sim_db)
        created_users = seed_sample_users(sim_db, now_ts=clock())

        policy = SecurityPolicy(
            max_failed_attempts=5,
            lockout_duration_seconds=15 * 60,
            progressive_delays=(0.0, 1.0, 2.0, 4.0, 8.0),
            rate_limit_max_requests=15,
            rate_limit_window_seconds=60,
        )
        security = SecurityManager(
            db_path=sim_db,
            log_file_path=audit_log_path,
            policy=policy,
            now_fn=clock,
            sleep_fn=recorded_delays.append,
        )
        auth = AuthService(db_path=sim_db, security_manager=security, now_fn=clock)

        report_lines: list[str] = [
            "======================================================================",
            "LOGIN ATTEMPT CONTROL SYSTEM - EDUCATIONAL SIMULATION & TEST REPORT",
            "======================================================================",
            f"Sample Accounts Seeded: {', '.join(created_users)}",
            "",
        ]

        # Scenario 1: Failed attempts + Successful login counter reset
        report_lines.append("[Scenario 1] Failed Attempts + Successful Login (alice @ 192.168.1.25)")
        for attempt in range(1, 3):
            clock.advance(3)
            res = auth.authenticate("alice", f"WrongPass{attempt}", "192.168.1.25")
            report_lines.append(
                f"  Attempt {attempt}: code={res.code}, status={res.status_code}, "
                f"failures={res.failed_attempts}/5, delay={res.delay_applied:.1f}s"
            )
        clock.advance(4)
        res_ok = auth.authenticate("alice", "AlicePass123!", "192.168.1.25")
        report_lines.append(
            f"  Attempt 3 (valid): code={res_ok.code}, status={res_ok.status_code}, "
            f"failures_after_reset={res_ok.failed_attempts}"
        )
        report_lines.append("")

        # Scenario 2: Brute-force simulation triggering 5-attempt lockout
        report_lines.append("[Scenario 2] Repeated Failures & 15-Minute Lockout (bob @ 192.168.1.50)")
        for attempt in range(1, 6):
            clock.advance(2)
            res = auth.authenticate("bob", f"BruteForce_{attempt}", "192.168.1.50")
            report_lines.append(
                f"  Attempt {attempt}: code={res.code}, status={res.status_code}, "
                f"locked={res.is_locked}, delay={res.delay_applied:.1f}s"
            )
        report_lines.append("")

        # Scenario 3: Correct password rejected during lockout
        report_lines.append("[Scenario 3] Valid Login Attempt During Lockout Period (bob @ 192.168.1.50)")
        clock.advance(60)
        blocked = auth.authenticate("bob", "BobSecure456!", "192.168.1.50")
        report_lines.append(
            f"  Result at +1m: code={blocked.code}, status={blocked.status_code}, "
            f"remaining_lock={blocked.remaining_lock_seconds}s"
        )
        report_lines.append("")

        # Scenario 4: Automatic unlock after 15 minutes
        report_lines.append("[Scenario 4] Automatic Account Unlock After 15 Minutes (bob @ 192.168.1.50)")
        clock.advance(14 * 60 + 5)
        unlocked = auth.authenticate("bob", "BobSecure456!", "192.168.1.50")
        report_lines.append(
            f"  Result at +15m 05s: code={unlocked.code}, status={unlocked.status_code}, "
            f"message={unlocked.message}"
        )
        report_lines.append("")

        # Scenario 5: Excessive request rate limiting & suspicious IP flagging
        report_lines.append("[Scenario 5] Excessive Request Rate Limiting & Suspicious IP Detection (10.0.0.99)")
        for i in range(1, 17):
            clock.advance(0.5)
            target = "charlie" if i <= 12 else f"probe_{i}"
            res = auth.authenticate(target, f"Guess_{i}", "10.0.0.99")
            if res.status_code == 429 or i in (1, 5, 15, 16):
                report_lines.append(
                    f"  Request #{i:02d} ({target}): code={res.code}, status={res.status_code}, "
                    f"retry_after={res.retry_after_seconds}s"
                )
        report_lines.append("")

        metrics = database.get_dashboard_metrics(sim_db)
        suspicious_ips = database.list_suspicious_ips(sim_db)
        stats = database.get_login_activity_statistics(sim_db)

        report_lines.extend(
            [
                "----------------------------------------------------------------------",
                "SUSPICIOUS IP DETECTIONS",
                "----------------------------------------------------------------------",
            ]
        )
        for s in suspicious_ips:
            report_lines.append(
                f"  {s['ip_address']} | severity={s['severity']} | risk={s['risk_score']}/100 | {s['reasons']}"
            )

        report_lines.extend(
            [
                "",
                "----------------------------------------------------------------------",
                "SUMMARY METRICS",
                "----------------------------------------------------------------------",
                f"Total Login Attempts : {metrics['total_attempts']}",
                f"Successful Logins    : {metrics['successful_logins']} ({stats['success_rate']}%)",
                f"Failed Logins        : {metrics['failed_attempts']}",
                f"Blocked Requests     : {metrics['blocked_attempts']}",
                f"Lockout Events       : {metrics['lockout_events']}",
                f"Currently Locked     : {metrics['locked_accounts']}",
                f"Suspicious IPs       : {metrics['suspicious_ips']}",
                f"Audit Log File       : {audit_log_path}",
                f"CSV Audit Export     : {csv_log_path}",
                f"Generated At         : {format_timestamp(clock())}",
            ]
        )

        csv_data = export_audit_logs_csv(sim_db)
        with open(csv_log_path, "w", encoding="utf-8", newline="") as cfh:
            cfh.write(csv_data)

    with open(results_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(report_lines) + "\n")

    return audit_log_path, csv_log_path, results_path


if __name__ == "__main__":
    audit_path, csv_path, report_path = run_simulation()
    print(f"Generated audit logs : {audit_path}")
    print(f"Generated CSV export : {csv_path}")
    print(f"Generated test report: {report_path}")
