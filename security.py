"""Security controls for brute-force prevention, lockout, rate limiting, and audit logging.

Implements:
- Failed login tracking by both username and IP address
- Complete login attempt history recording (username, IP, timestamp, outcome)
- Account lockout after 5 consecutive failed attempts for 15 minutes
- Automatic account unlocking once the 15-minute lockout period expires
- Progressive delays on repeated failed login attempts
- Sliding-window IP rate limiting to block excessive login requests
- Suspicious login activity & IP risk detection
- Thread-safe file + SQLite security audit logging & CSV export
"""

from __future__ import annotations

import csv
import io
import os
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable

import database

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_AUDIT_LOG_PATH = os.path.join(BASE_DIR, "logs", "security_audit.log")


@dataclass(frozen=True)
class SecurityPolicy:
    """Configuration values governing account lockout, rate limiting, and detection."""

    max_failed_attempts: int = 5
    lockout_duration_seconds: int = 15 * 60  # 15 minutes
    progressive_delays: tuple[float, ...] = (0.0, 1.0, 2.0, 4.0, 8.0)
    rate_limit_max_requests: int = 15
    rate_limit_window_seconds: int = 60
    suspicious_failure_threshold: int = 3
    suspicious_distinct_users_threshold: int = 3


@dataclass(frozen=True)
class RateLimitResult:
    """Outcome of a sliding-window IP rate-limit check."""

    allowed: bool
    requests_in_window: int
    limit: int
    retry_after_seconds: int


@dataclass(frozen=True)
class LockStatus:
    """Current lock state for a user account."""

    exists: bool
    is_locked: bool
    failed_attempts: int
    locked_until: float | None
    remaining_seconds: int
    auto_unlocked: bool = False


@dataclass(frozen=True)
class FailedAttemptOutcome:
    """Result returned after recording a failed login attempt."""

    failed_attempts: int
    remaining_attempts: int
    is_locked: bool
    locked_until: float | None
    lockout_seconds: int
    delay_applied: float
    ip_failed_attempts: int
    suspicious_severity: str | None = None


def format_timestamp(epoch_ts: float) -> str:
    """Format an epoch timestamp as a readable local timestamp string."""
    return datetime.fromtimestamp(epoch_ts).strftime("%Y-%m-%d %H:%M:%S")


def format_duration(seconds: int) -> str:
    """Format a duration in seconds into a readable string (e.g. '14m 32s')."""
    seconds = max(0, int(seconds))
    minutes, rem_seconds = divmod(seconds, 60)
    if minutes > 0:
        return f"{minutes}m {rem_seconds:02d}s"
    return f"{rem_seconds}s"


class AuditLogger:
    """Writes structured security events to both a log file and SQLite."""

    def __init__(
        self,
        db_path: str = database.DEFAULT_DB_PATH,
        log_file_path: str = DEFAULT_AUDIT_LOG_PATH,
        now_fn: Callable[[], float] = time.time,
    ) -> None:
        self.db_path = db_path
        self.log_file_path = log_file_path
        self.now_fn = now_fn
        self._lock = threading.Lock()

        log_dir = os.path.dirname(os.path.abspath(self.log_file_path))
        if log_dir and not os.path.exists(log_dir):
            os.makedirs(log_dir, exist_ok=True)

    def log_event(
        self,
        event_type: str,
        username: str,
        ip_address: str,
        status: str,
        details: str,
        epoch_ts: float | None = None,
    ) -> str:
        """Persist a security event to SQLite and append it to the audit log file."""
        ts = epoch_ts if epoch_ts is not None else self.now_fn()
        formatted_ts = format_timestamp(ts)
        safe_user = username.strip() or "<empty>"
        safe_ip = ip_address.strip() or "unknown"
        line = (
            f"[{formatted_ts}] [{event_type}] "
            f"user={safe_user} ip={safe_ip} status={status} | {details}"
        )

        with self._lock:
            database.insert_audit_log(
                db_path=self.db_path,
                timestamp=formatted_ts,
                epoch_time=ts,
                event_type=event_type,
                username=safe_user,
                ip_address=safe_ip,
                status=status,
                details=details,
            )
            log_dir = os.path.dirname(os.path.abspath(self.log_file_path))
            if log_dir and not os.path.exists(log_dir):
                os.makedirs(log_dir, exist_ok=True)
            with open(self.log_file_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")

        return line


class SecurityManager:
    """Coordinates lockout enforcement, auto-unlock, rate limiting, and audit logging."""

    def __init__(
        self,
        db_path: str = database.DEFAULT_DB_PATH,
        log_file_path: str = DEFAULT_AUDIT_LOG_PATH,
        policy: SecurityPolicy | None = None,
        now_fn: Callable[[], float] = time.time,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.db_path = db_path
        self.policy = policy or SecurityPolicy()
        self.now_fn = now_fn
        self.sleep_fn = sleep_fn
        self.audit_logger = AuditLogger(
            db_path=db_path,
            log_file_path=log_file_path,
            now_fn=now_fn,
        )

    def evaluate_suspicious_ip(
        self,
        ip_address: str,
        username: str = "",
        now_ts: float | None = None,
    ) -> dict[str, Any] | None:
        """Analyze IP behavior and flag suspicious activity (brute force / credential stuffing)."""
        ts = now_ts if now_ts is not None else self.now_fn()
        summary = database.get_ip_activity_summary(self.db_path, ip_address)
        failed = summary["failed_attempts"]
        distinct_users = summary["distinct_usernames"]
        lockouts = summary["lockouts_triggered"]
        rate_limits = summary["rate_limits_triggered"]

        risk_score = 0
        reasons: list[str] = []

        if failed >= 10:
            risk_score += 50
            reasons.append(f"{failed} failed login attempts")
        elif failed >= self.policy.max_failed_attempts:
            risk_score += 35
            reasons.append(f"{failed} failed login attempts")
        elif failed >= self.policy.suspicious_failure_threshold:
            risk_score += 25
            reasons.append(f"{failed} repeated login failures")

        if distinct_users >= self.policy.suspicious_distinct_users_threshold:
            risk_score += 35
            reasons.append(f"Targeted {distinct_users} distinct accounts")
        elif distinct_users >= 2 and failed >= 2:
            risk_score += 20
            reasons.append(f"Probed {distinct_users} accounts")

        if lockouts > 0:
            risk_score += 30
            reasons.append(f"Triggered {lockouts} account lockout(s)")

        if rate_limits > 0:
            risk_score += 35
            reasons.append(f"Exceeded rate limit {rate_limits} time(s)")

        risk_score = min(100, risk_score)
        if risk_score < 25:
            return None

        if risk_score >= 75:
            severity = "CRITICAL"
        elif risk_score >= 50:
            severity = "HIGH"
        else:
            severity = "MEDIUM"

        reason_text = "; ".join(reasons) if reasons else "Anomalous authentication pattern"
        existing = database.get_suspicious_ip(self.db_path, ip_address)
        first_seen = (
            float(existing["first_seen_at"])
            if existing is not None
            else float(summary["first_seen_at"] or ts)
        )

        database.upsert_suspicious_ip(
            db_path=self.db_path,
            ip_address=ip_address,
            risk_score=risk_score,
            severity=severity,
            failed_attempts=failed,
            total_attempts=summary["total_attempts"],
            distinct_usernames=distinct_users,
            lockouts_triggered=lockouts,
            rate_limits_triggered=rate_limits,
            reasons=reason_text,
            first_seen_at=first_seen,
            last_seen_at=ts,
            is_flagged=True,
        )

        # Log an alert when first flagged or when severity escalates
        severity_rank = {"MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        prev_rank = severity_rank.get(existing["severity"], 0) if existing else 0
        if severity_rank.get(severity, 0) > prev_rank:
            self.audit_logger.log_event(
                event_type="SUSPICIOUS_ACTIVITY",
                username=username or "multiple",
                ip_address=ip_address,
                status="WARNING" if severity == "MEDIUM" else "BLOCKED",
                details=(
                    f"Suspicious IP flagged ({severity}, risk={risk_score}/100): "
                    f"{reason_text}."
                ),
                epoch_ts=ts,
            )

        return {
            "ip_address": ip_address,
            "risk_score": risk_score,
            "severity": severity,
            "reasons": reason_text,
        }

    def check_rate_limit(
        self,
        ip_address: str,
        username: str = "",
        now_ts: float | None = None,
    ) -> RateLimitResult:
        """Check whether an IP address has exceeded the allowed request rate."""
        ts = now_ts if now_ts is not None else self.now_fn()
        prune_before = ts - self.policy.rate_limit_window_seconds
        req_count = database.record_request_timestamp(
            db_path=self.db_path,
            ip_address=ip_address,
            now_ts=ts,
            prune_before_ts=prune_before,
        )
        allowed = req_count <= self.policy.rate_limit_max_requests
        retry_after = 0 if allowed else self.policy.rate_limit_window_seconds

        if not allowed:
            database.insert_login_attempt(
                db_path=self.db_path,
                username=username.strip() or "<empty>",
                ip_address=ip_address,
                timestamp=format_timestamp(ts),
                epoch_time=ts,
                success=False,
                outcome_code="RATE_LIMITED",
                failure_reason="IP rate limit exceeded",
                attempt_number=req_count,
                delay_applied=0.0,
            )
            self.audit_logger.log_event(
                event_type="RATE_LIMITED",
                username=username,
                ip_address=ip_address,
                status="BLOCKED",
                details=(
                    f"Excessive login requests detected ({req_count} requests in "
                    f"{self.policy.rate_limit_window_seconds}s; limit={self.policy.rate_limit_max_requests})."
                ),
                epoch_ts=ts,
            )
            self.evaluate_suspicious_ip(ip_address=ip_address, username=username, now_ts=ts)

        return RateLimitResult(
            allowed=allowed,
            requests_in_window=req_count,
            limit=self.policy.rate_limit_max_requests,
            retry_after_seconds=retry_after,
        )

    def get_lock_status(
        self,
        username: str,
        ip_address: str = "system",
        now_ts: float | None = None,
    ) -> LockStatus:
        """Inspect a user's lock state, automatically unlocking if 15 minutes have elapsed."""
        ts = now_ts if now_ts is not None else self.now_fn()
        user = database.get_user(self.db_path, username)
        if user is None:
            return LockStatus(
                exists=False,
                is_locked=False,
                failed_attempts=0,
                locked_until=None,
                remaining_seconds=0,
                auto_unlocked=False,
            )

        is_locked = bool(user["is_locked"])
        locked_until = user["locked_until"]
        failed_attempts = int(user["failed_attempts"])

        if is_locked and locked_until is not None and ts >= float(locked_until):
            database.unlock_user(self.db_path, username)
            database.reset_ip_failures_for_user(self.db_path, username)
            self.audit_logger.log_event(
                event_type="ACCOUNT_UNLOCKED",
                username=username,
                ip_address=ip_address,
                status="INFO",
                details="Account automatically unlocked after 15-minute lockout period expired.",
                epoch_ts=ts,
            )
            return LockStatus(
                exists=True,
                is_locked=False,
                failed_attempts=0,
                locked_until=None,
                remaining_seconds=0,
                auto_unlocked=True,
            )

        remaining = 0
        if is_locked and locked_until is not None:
            remaining = max(0, int(round(float(locked_until) - ts)))

        return LockStatus(
            exists=True,
            is_locked=is_locked,
            failed_attempts=failed_attempts,
            locked_until=float(locked_until) if locked_until is not None else None,
            remaining_seconds=remaining,
            auto_unlocked=False,
        )

    def manual_unlock_user(
        self,
        username: str,
        admin_username: str,
        ip_address: str = "127.0.0.1",
        now_ts: float | None = None,
    ) -> bool:
        """Allow an administrator to manually unlock a locked user account."""
        ts = now_ts if now_ts is not None else self.now_fn()
        user = database.get_user(self.db_path, username)
        if user is None:
            return False

        database.unlock_user(self.db_path, username)
        database.reset_ip_failures_for_user(self.db_path, username)
        self.audit_logger.log_event(
            event_type="ACCOUNT_UNLOCKED",
            username=username,
            ip_address=ip_address,
            status="INFO",
            details=f"Account manually unlocked by administrator '{admin_username}'.",
            epoch_ts=ts,
        )
        return True

    def refresh_expired_locks(self, now_ts: float | None = None) -> list[str]:
        """Automatically unlock all accounts whose lockout period has expired."""
        ts = now_ts if now_ts is not None else self.now_fn()
        unlocked: list[str] = []
        for user in database.get_locked_users(self.db_path):
            status = self.get_lock_status(user["username"], ip_address="system", now_ts=ts)
            if status.auto_unlocked:
                unlocked.append(user["username"])
        return unlocked

    def compute_progressive_delay(self, failure_count: int) -> float:
        """Compute progressive delay in seconds based on consecutive failure count."""
        if failure_count <= 0 or not self.policy.progressive_delays:
            return 0.0
        idx = min(failure_count - 1, len(self.policy.progressive_delays) - 1)
        return float(self.policy.progressive_delays[idx])

    def record_blocked_locked_attempt(
        self,
        username: str,
        ip_address: str,
        remaining_seconds: int,
        now_ts: float | None = None,
    ) -> None:
        """Audit-log a login attempt rejected because the account is currently locked."""
        ts = now_ts if now_ts is not None else self.now_fn()
        database.insert_login_attempt(
            db_path=self.db_path,
            username=username,
            ip_address=ip_address,
            timestamp=format_timestamp(ts),
            epoch_time=ts,
            success=False,
            outcome_code="ACCOUNT_LOCKED",
            failure_reason="Attempted login while account locked",
            attempt_number=self.policy.max_failed_attempts,
            delay_applied=0.0,
        )
        database.record_ip_attempt(
            db_path=self.db_path,
            ip_address=ip_address,
            username=username,
            success=False,
            now_ts=ts,
        )
        self.audit_logger.log_event(
            event_type="LOGIN_BLOCKED_LOCKED",
            username=username,
            ip_address=ip_address,
            status="LOCKED",
            details=(
                f"Login rejected because account is locked. "
                f"Remaining lockout time: {format_duration(remaining_seconds)}."
            ),
            epoch_ts=ts,
        )
        self.evaluate_suspicious_ip(ip_address=ip_address, username=username, now_ts=ts)

    def record_failed_attempt(
        self,
        username: str,
        ip_address: str,
        reason: str = "Invalid username or password",
        now_ts: float | None = None,
    ) -> FailedAttemptOutcome:
        """Track a failed login by username & IP, apply progressive delay, and lock at threshold."""
        ts = now_ts if now_ts is not None else self.now_fn()

        ip_row = database.record_ip_attempt(
            db_path=self.db_path,
            ip_address=ip_address,
            username=username,
            success=False,
            now_ts=ts,
        )
        ip_failed_attempts = int(ip_row["failed_attempts"])

        user = database.get_user(self.db_path, username)
        if user is not None:
            new_failed = int(user["failed_attempts"]) + 1
            should_lock = new_failed >= self.policy.max_failed_attempts
            locked_until = (
                ts + self.policy.lockout_duration_seconds if should_lock else None
            )
            database.update_user_failed_attempt(
                db_path=self.db_path,
                username=username,
                failed_attempts=new_failed,
                is_locked=should_lock,
                locked_until=locked_until,
                last_failed_ip=ip_address,
            )
        else:
            new_failed = ip_failed_attempts
            should_lock = False
            locked_until = None

        delay_seconds = self.compute_progressive_delay(new_failed)
        remaining_attempts = max(0, self.policy.max_failed_attempts - new_failed)

        database.insert_login_attempt(
            db_path=self.db_path,
            username=username,
            ip_address=ip_address,
            timestamp=format_timestamp(ts),
            epoch_time=ts,
            success=False,
            outcome_code="INVALID_CREDENTIALS",
            failure_reason=reason,
            attempt_number=new_failed,
            delay_applied=delay_seconds,
        )

        self.audit_logger.log_event(
            event_type="FAILED_LOGIN",
            username=username,
            ip_address=ip_address,
            status="WARNING",
            details=(
                f"{reason}. Attempt {new_failed}/{self.policy.max_failed_attempts} "
                f"(IP failures={ip_failed_attempts}). Progressive delay={delay_seconds:.2f}s."
            ),
            epoch_ts=ts,
        )

        if should_lock and locked_until is not None:
            self.audit_logger.log_event(
                event_type="ACCOUNT_LOCKED",
                username=username,
                ip_address=ip_address,
                status="LOCKED",
                details=(
                    f"Account automatically locked for {self.policy.lockout_duration_seconds // 60} "
                    f"minutes until {format_timestamp(locked_until)} after "
                    f"{new_failed} consecutive failed attempts."
                ),
                epoch_ts=ts,
            )

        suspicious = self.evaluate_suspicious_ip(
            ip_address=ip_address,
            username=username,
            now_ts=ts,
        )

        if delay_seconds > 0:
            self.sleep_fn(delay_seconds)

        return FailedAttemptOutcome(
            failed_attempts=new_failed,
            remaining_attempts=remaining_attempts,
            is_locked=should_lock,
            locked_until=locked_until,
            lockout_seconds=self.policy.lockout_duration_seconds if should_lock else 0,
            delay_applied=delay_seconds,
            ip_failed_attempts=ip_failed_attempts,
            suspicious_severity=suspicious["severity"] if suspicious else None,
        )

    def record_successful_login(
        self,
        username: str,
        ip_address: str,
        now_ts: float | None = None,
    ) -> None:
        """Reset failed counters for user & IP and write a success audit log."""
        ts = now_ts if now_ts is not None else self.now_fn()
        database.insert_login_attempt(
            db_path=self.db_path,
            username=username,
            ip_address=ip_address,
            timestamp=format_timestamp(ts),
            epoch_time=ts,
            success=True,
            outcome_code="LOGIN_SUCCESS",
            failure_reason="",
            attempt_number=0,
            delay_applied=0.0,
        )
        database.reset_user_on_success(
            db_path=self.db_path,
            username=username,
            login_ip=ip_address,
            login_ts=ts,
        )
        database.record_ip_attempt(
            db_path=self.db_path,
            ip_address=ip_address,
            username=username,
            success=True,
            now_ts=ts,
        )
        database.reset_ip_failures_for_user(self.db_path, username)
        self.audit_logger.log_event(
            event_type="LOGIN_SUCCESS",
            username=username,
            ip_address=ip_address,
            status="SUCCESS",
            details="User authenticated successfully. Failed login counter reset to 0.",
            epoch_ts=ts,
        )


def export_audit_logs_csv(
    db_path: str,
    event_type: str | None = None,
    search: str | None = None,
) -> str:
    """Export filtered security audit logs as a CSV formatted string."""
    logs = database.get_audit_logs(
        db_path=db_path,
        limit=0,
        event_type=event_type,
        search=search,
    )
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Timestamp", "Event Type", "Username", "IP Address", "Status", "Details"])
    for row in logs:
        writer.writerow(
            [
                row["id"],
                row["timestamp"],
                row["event_type"],
                row["username"],
                row["ip_address"],
                row["status"],
                row["details"],
            ]
        )
    return output.getvalue()
