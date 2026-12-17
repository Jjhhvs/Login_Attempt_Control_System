"""SQLite database management for the Login Attempt Control System.

This module creates and manages all database tables used for:
- User accounts, hashed passwords, and lockout state
- Complete login attempt history (username, IP, timestamp, outcome)
- Failed login tracking by IP address and username
- Suspicious IP address detection and risk scoring
- Sliding-window request tracking for rate limiting
- Persistent security audit logs for monitoring and CSV export
"""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Iterator

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "login_security.db")


@contextmanager
def get_connection(db_path: str = DEFAULT_DB_PATH) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection and ensure it closes cleanly."""
    parent_dir = os.path.dirname(os.path.abspath(db_path))
    if parent_dir and not os.path.exists(parent_dir):
        os.makedirs(parent_dir, exist_ok=True)

    conn = sqlite3.connect(db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: str = DEFAULT_DB_PATH) -> None:
    """Create database tables and indexes if they do not already exist."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                is_locked INTEGER NOT NULL DEFAULT 0,
                locked_until REAL,
                last_failed_ip TEXT,
                last_login_at REAL,
                last_login_ip TEXT,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                epoch_time REAL NOT NULL,
                success INTEGER NOT NULL,
                outcome_code TEXT NOT NULL,
                failure_reason TEXT NOT NULL DEFAULT '',
                attempt_number INTEGER NOT NULL DEFAULT 0,
                delay_applied REAL NOT NULL DEFAULT 0.0
            );

            CREATE INDEX IF NOT EXISTS idx_login_attempts_epoch
                ON login_attempts (epoch_time DESC);

            CREATE INDEX IF NOT EXISTS idx_login_attempts_ip
                ON login_attempts (ip_address, epoch_time DESC);

            CREATE INDEX IF NOT EXISTS idx_login_attempts_user
                ON login_attempts (username, epoch_time DESC);

            CREATE TABLE IF NOT EXISTS ip_tracking (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                username TEXT NOT NULL DEFAULT '',
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                total_attempts INTEGER NOT NULL DEFAULT 0,
                last_attempt_at REAL NOT NULL,
                updated_at REAL NOT NULL,
                UNIQUE (ip_address, username)
            );

            CREATE TABLE IF NOT EXISTS suspicious_ips (
                ip_address TEXT PRIMARY KEY,
                risk_score INTEGER NOT NULL DEFAULT 0,
                severity TEXT NOT NULL DEFAULT 'LOW',
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                total_attempts INTEGER NOT NULL DEFAULT 0,
                distinct_usernames INTEGER NOT NULL DEFAULT 0,
                lockouts_triggered INTEGER NOT NULL DEFAULT 0,
                rate_limits_triggered INTEGER NOT NULL DEFAULT 0,
                reasons TEXT NOT NULL DEFAULT '',
                first_seen_at REAL NOT NULL,
                last_seen_at REAL NOT NULL,
                is_flagged INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS request_windows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                requested_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_request_windows_ip_time
                ON request_windows (ip_address, requested_at);

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                epoch_time REAL NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                status TEXT NOT NULL,
                details TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_audit_logs_epoch
                ON audit_logs (epoch_time DESC);
            """
        )


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    """Convert a sqlite3.Row into a standard dictionary."""
    return dict(row) if row is not None else None


def get_user(db_path: str, username: str) -> dict[str, Any] | None:
    """Fetch a single user record by username (case-sensitive exact match)."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return _row_to_dict(row)


def create_user(
    db_path: str,
    username: str,
    password_hash: str,
    role: str = "user",
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Insert a new user into the database and return the created record."""
    created_at = now_ts if now_ts is not None else time.time()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO users (username, password_hash, role, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (username, password_hash, role, created_at),
        )
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return dict(row)


def list_users(db_path: str) -> list[dict[str, Any]]:
    """Return all user accounts ordered alphabetically by username."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, username, role, failed_attempts, is_locked, locked_until,
                   last_failed_ip, last_login_at, last_login_ip, created_at
            FROM users
            ORDER BY username ASC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def get_locked_users(db_path: str) -> list[dict[str, Any]]:
    """Return all users currently flagged as locked."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM users WHERE is_locked = 1 ORDER BY username ASC"
        ).fetchall()
    return [dict(row) for row in rows]


def update_user_failed_attempt(
    db_path: str,
    username: str,
    failed_attempts: int,
    is_locked: bool,
    locked_until: float | None,
    last_failed_ip: str,
) -> None:
    """Update a user's failed attempt counter and lockout state."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE users
            SET failed_attempts = ?,
                is_locked = ?,
                locked_until = ?,
                last_failed_ip = ?
            WHERE username = ?
            """,
            (
                failed_attempts,
                1 if is_locked else 0,
                locked_until,
                last_failed_ip,
                username,
            ),
        )


def reset_user_on_success(
    db_path: str,
    username: str,
    login_ip: str,
    login_ts: float,
) -> None:
    """Reset failed attempts and lock state after a successful login."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE users
            SET failed_attempts = 0,
                is_locked = 0,
                locked_until = NULL,
                last_login_at = ?,
                last_login_ip = ?
            WHERE username = ?
            """,
            (login_ts, login_ip, username),
        )


def unlock_user(db_path: str, username: str) -> None:
    """Clear lockout flags and reset failed attempts for an unlocked user."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE users
            SET failed_attempts = 0,
                is_locked = 0,
                locked_until = NULL
            WHERE username = ?
            """,
            (username,),
        )


def insert_login_attempt(
    db_path: str,
    username: str,
    ip_address: str,
    timestamp: str,
    epoch_time: float,
    success: bool,
    outcome_code: str,
    failure_reason: str = "",
    attempt_number: int = 0,
    delay_applied: float = 0.0,
) -> None:
    """Record an individual login attempt in the login_attempts history table."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO login_attempts
                (username, ip_address, timestamp, epoch_time, success,
                 outcome_code, failure_reason, attempt_number, delay_applied)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                username,
                ip_address,
                timestamp,
                epoch_time,
                1 if success else 0,
                outcome_code,
                failure_reason,
                attempt_number,
                delay_applied,
            ),
        )


def get_login_attempts(
    db_path: str,
    username: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Query login attempt history, optionally filtered by username."""
    query = "SELECT * FROM login_attempts WHERE 1=1"
    params: list[Any] = []
    if username:
        query += " AND username = ?"
        params.append(username)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def get_ip_tracking_entry(
    db_path: str,
    ip_address: str,
    username: str,
) -> dict[str, Any] | None:
    """Get tracking data for a specific (ip_address, username) pair."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT * FROM ip_tracking
            WHERE ip_address = ? AND username = ?
            """,
            (ip_address, username),
        ).fetchone()
    return _row_to_dict(row)


def record_ip_attempt(
    db_path: str,
    ip_address: str,
    username: str,
    success: bool,
    now_ts: float,
) -> dict[str, Any]:
    """Record a login attempt per (ip_address, username) pair."""
    with get_connection(db_path) as conn:
        existing = conn.execute(
            """
            SELECT * FROM ip_tracking
            WHERE ip_address = ? AND username = ?
            """,
            (ip_address, username),
        ).fetchone()

        if existing is None:
            failed_count = 0 if success else 1
            conn.execute(
                """
                INSERT INTO ip_tracking
                    (ip_address, username, failed_attempts, total_attempts, last_attempt_at, updated_at)
                VALUES (?, ?, ?, 1, ?, ?)
                """,
                (ip_address, username, failed_count, now_ts, now_ts),
            )
        else:
            new_failed = 0 if success else int(existing["failed_attempts"]) + 1
            new_total = int(existing["total_attempts"]) + 1
            conn.execute(
                """
                UPDATE ip_tracking
                SET failed_attempts = ?,
                    total_attempts = ?,
                    last_attempt_at = ?,
                    updated_at = ?
                WHERE ip_address = ? AND username = ?
                """,
                (new_failed, new_total, now_ts, now_ts, ip_address, username),
            )

        updated = conn.execute(
            """
            SELECT * FROM ip_tracking
            WHERE ip_address = ? AND username = ?
            """,
            (ip_address, username),
        ).fetchone()
    return dict(updated)


def reset_ip_failures_for_user(
    db_path: str,
    username: str,
    ip_address: str | None = None,
) -> None:
    """Reset consecutive failed_attempts in ip_tracking for a username (or pair)."""
    with get_connection(db_path) as conn:
        if ip_address is not None:
            conn.execute(
                """
                UPDATE ip_tracking
                SET failed_attempts = 0
                WHERE username = ? AND ip_address = ?
                """,
                (username, ip_address),
            )
        else:
            conn.execute(
                """
                UPDATE ip_tracking
                SET failed_attempts = 0
                WHERE username = ?
                """,
                (username,),
            )


def list_ip_tracking(db_path: str, limit: int = 50) -> list[dict[str, Any]]:
    """Return tracked IP and username pairs ordered by most recent attempt."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM ip_tracking
            ORDER BY last_attempt_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_ip_activity_summary(db_path: str, ip_address: str) -> dict[str, Any]:
    """Aggregate activity stats for a single IP address across attempts and logs."""
    with get_connection(db_path) as conn:
        att_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_attempts,
                SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failed_attempts,
                COUNT(DISTINCT CASE WHEN username != '' THEN username END) AS distinct_usernames,
                MIN(epoch_time) AS first_seen_at,
                MAX(epoch_time) AS last_seen_at
            FROM login_attempts
            WHERE ip_address = ?
            """,
            (ip_address,),
        ).fetchone()

        log_row = conn.execute(
            """
            SELECT
                SUM(CASE WHEN event_type = 'ACCOUNT_LOCKED' THEN 1 ELSE 0 END) AS lockouts_triggered,
                SUM(CASE WHEN event_type = 'RATE_LIMITED' THEN 1 ELSE 0 END) AS rate_limits_triggered
            FROM audit_logs
            WHERE ip_address = ?
            """,
            (ip_address,),
        ).fetchone()

        track_row = conn.execute(
            """
            SELECT COALESCE(SUM(failed_attempts), 0) AS active_failures,
                   COALESCE(SUM(total_attempts), 0) AS tracked_total,
                   COUNT(DISTINCT CASE WHEN username != '' THEN username END) AS tracked_users,
                   MAX(last_attempt_at) AS tracked_last_at
            FROM ip_tracking
            WHERE ip_address = ?
            """,
            (ip_address,),
        ).fetchone()

    total_attempts = int((att_row["total_attempts"] or 0) or (track_row["tracked_total"] or 0))
    failed_attempts = int(att_row["failed_attempts"] or 0)
    distinct_usernames = max(
        int(att_row["distinct_usernames"] or 0),
        int(track_row["tracked_users"] or 0),
    )
    return {
        "total_attempts": total_attempts,
        "failed_attempts": failed_attempts,
        "active_failures": int(track_row["active_failures"] or 0),
        "distinct_usernames": distinct_usernames,
        "lockouts_triggered": int(log_row["lockouts_triggered"] or 0),
        "rate_limits_triggered": int(log_row["rate_limits_triggered"] or 0),
        "first_seen_at": att_row["first_seen_at"] or track_row["tracked_last_at"],
        "last_seen_at": att_row["last_seen_at"] or track_row["tracked_last_at"],
    }


def get_suspicious_ip(db_path: str, ip_address: str) -> dict[str, Any] | None:
    """Return a single suspicious IP record if present."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM suspicious_ips WHERE ip_address = ?",
            (ip_address,),
        ).fetchone()
    return _row_to_dict(row)


def upsert_suspicious_ip(
    db_path: str,
    ip_address: str,
    risk_score: int,
    severity: str,
    failed_attempts: int,
    total_attempts: int,
    distinct_usernames: int,
    lockouts_triggered: int,
    rate_limits_triggered: int,
    reasons: str,
    first_seen_at: float,
    last_seen_at: float,
    is_flagged: bool = True,
) -> None:
    """Insert or update a suspicious IP record."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO suspicious_ips (
                ip_address, risk_score, severity, failed_attempts, total_attempts,
                distinct_usernames, lockouts_triggered, rate_limits_triggered,
                reasons, first_seen_at, last_seen_at, is_flagged
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ip_address) DO UPDATE SET
                risk_score = excluded.risk_score,
                severity = excluded.severity,
                failed_attempts = excluded.failed_attempts,
                total_attempts = excluded.total_attempts,
                distinct_usernames = excluded.distinct_usernames,
                lockouts_triggered = excluded.lockouts_triggered,
                rate_limits_triggered = excluded.rate_limits_triggered,
                reasons = excluded.reasons,
                last_seen_at = excluded.last_seen_at,
                is_flagged = excluded.is_flagged
            """,
            (
                ip_address,
                risk_score,
                severity,
                failed_attempts,
                total_attempts,
                distinct_usernames,
                lockouts_triggered,
                rate_limits_triggered,
                reasons,
                first_seen_at,
                last_seen_at,
                1 if is_flagged else 0,
            ),
        )


def list_suspicious_ips(db_path: str, limit: int = 30) -> list[dict[str, Any]]:
    """Return flagged suspicious IPs ordered by risk_score descending."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM suspicious_ips
            WHERE is_flagged = 1
            ORDER BY risk_score DESC, last_seen_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def record_request_timestamp(
    db_path: str,
    ip_address: str,
    now_ts: float,
    prune_before_ts: float,
) -> int:
    """Prune expired window entries, insert current request, and return window count."""
    with get_connection(db_path) as conn:
        conn.execute(
            "DELETE FROM request_windows WHERE requested_at < ?",
            (prune_before_ts,),
        )
        conn.execute(
            "INSERT INTO request_windows (ip_address, requested_at) VALUES (?, ?)",
            (ip_address, now_ts),
        )
        row = conn.execute(
            """
            SELECT COUNT(*) AS req_count
            FROM request_windows
            WHERE ip_address = ? AND requested_at >= ?
            """,
            (ip_address, prune_before_ts),
        ).fetchone()
    return int(row["req_count"])


def insert_audit_log(
    db_path: str,
    timestamp: str,
    epoch_time: float,
    event_type: str,
    username: str,
    ip_address: str,
    status: str,
    details: str,
) -> None:
    """Insert a security audit log entry into SQLite."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs
                (timestamp, epoch_time, event_type, username, ip_address, status, details)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (timestamp, epoch_time, event_type, username, ip_address, status, details),
        )


def get_audit_logs(
    db_path: str,
    limit: int = 100,
    event_type: str | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    """Query recent security audit logs with optional event_type and text filters."""
    query = "SELECT * FROM audit_logs WHERE 1=1"
    params: list[Any] = []

    if event_type and event_type.upper() != "ALL":
        query += " AND event_type = ?"
        params.append(event_type.upper())

    if search:
        like_term = f"%{search.strip()}%"
        query += " AND (username LIKE ? OR ip_address LIKE ? OR details LIKE ? OR event_type LIKE ?)"
        params.extend([like_term, like_term, like_term, like_term])

    query += " ORDER BY id DESC"
    if limit > 0:
        query += " LIMIT ?"
        params.append(limit)

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(row) for row in rows]


def get_dashboard_metrics(db_path: str) -> dict[str, int]:
    """Compute aggregate authentication and security metrics for the dashboard."""
    with get_connection(db_path) as conn:
        counts_row = conn.execute(
            """
            SELECT
                SUM(CASE WHEN event_type IN ('LOGIN_SUCCESS', 'FAILED_LOGIN', 'LOGIN_BLOCKED_LOCKED', 'RATE_LIMITED') THEN 1 ELSE 0 END) AS total_attempts,
                SUM(CASE WHEN event_type = 'LOGIN_SUCCESS' THEN 1 ELSE 0 END) AS successful_logins,
                SUM(CASE WHEN event_type = 'FAILED_LOGIN' THEN 1 ELSE 0 END) AS failed_attempts,
                SUM(CASE WHEN event_type IN ('LOGIN_BLOCKED_LOCKED', 'RATE_LIMITED') THEN 1 ELSE 0 END) AS blocked_attempts,
                SUM(CASE WHEN event_type = 'ACCOUNT_LOCKED' THEN 1 ELSE 0 END) AS lockout_events
            FROM audit_logs
            """
        ).fetchone()

        users_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_accounts,
                SUM(CASE WHEN is_locked = 1 THEN 1 ELSE 0 END) AS locked_accounts
            FROM users
            """
        ).fetchone()

        ip_row = conn.execute(
            "SELECT COUNT(DISTINCT ip_address) AS tracked_ips FROM ip_tracking"
        ).fetchone()

        susp_row = conn.execute(
            "SELECT COUNT(*) AS suspicious_ips FROM suspicious_ips WHERE is_flagged = 1"
        ).fetchone()

    return {
        "total_attempts": int(counts_row["total_attempts"] or 0),
        "successful_logins": int(counts_row["successful_logins"] or 0),
        "failed_attempts": int(counts_row["failed_attempts"] or 0),
        "blocked_attempts": int(counts_row["blocked_attempts"] or 0),
        "lockout_events": int(counts_row["lockout_events"] or 0),
        "total_accounts": int(users_row["total_accounts"] or 0),
        "locked_accounts": int(users_row["locked_accounts"] or 0),
        "tracked_ips": int(ip_row["tracked_ips"] or 0),
        "suspicious_ips": int(susp_row["suspicious_ips"] or 0),
    }


def get_login_activity_statistics(
    db_path: str,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Compute chart-ready login activity statistics and event breakdowns."""
    with get_connection(db_path) as conn:
        attempt_rows = conn.execute(
            """
            SELECT epoch_time, success, outcome_code, delay_applied
            FROM login_attempts
            ORDER BY epoch_time ASC
            """
        ).fetchall()

        event_rows = conn.execute(
            """
            SELECT event_type, COUNT(*) AS count
            FROM audit_logs
            GROUP BY event_type
            ORDER BY count DESC
            """
        ).fetchall()

    total = len(attempt_rows)
    success_count = sum(1 for r in attempt_rows if int(r["success"]) == 1)
    failed_count = sum(1 for r in attempt_rows if r["outcome_code"] == "INVALID_CREDENTIALS")
    blocked_count = sum(
        1 for r in attempt_rows if r["outcome_code"] in ("ACCOUNT_LOCKED", "RATE_LIMITED")
    )
    avg_delay = (
        round(sum(float(r["delay_applied"] or 0.0) for r in attempt_rows) / total, 2)
        if total > 0
        else 0.0
    )

    # Build timeline buckets from recorded attempts (up to 8 readable time intervals)
    timeline: list[dict[str, Any]] = []
    if attempt_rows:
        min_ts = float(attempt_rows[0]["epoch_time"])
        max_ts = float(attempt_rows[-1]["epoch_time"])
        span = max(60.0, max_ts - min_ts)
        bucket_count = 6 if span <= 1800 else 8
        bucket_size = span / bucket_count

        buckets = [
            {
                "label": datetime.fromtimestamp(min_ts + i * bucket_size).strftime("%H:%M:%S"),
                "success": 0,
                "failed": 0,
                "blocked": 0,
            }
            for i in range(bucket_count)
        ]

        for row in attempt_rows:
            ts = float(row["epoch_time"])
            idx = min(bucket_count - 1, max(0, int((ts - min_ts) / bucket_size)))
            if int(row["success"]) == 1:
                buckets[idx]["success"] += 1
            elif row["outcome_code"] in ("ACCOUNT_LOCKED", "RATE_LIMITED"):
                buckets[idx]["blocked"] += 1
            else:
                buckets[idx]["failed"] += 1

        timeline = buckets

    event_breakdown = [
        {"event_type": row["event_type"], "count": int(row["count"])}
        for row in event_rows
    ]

    return {
        "total_recorded": total,
        "success_count": success_count,
        "failed_count": failed_count,
        "blocked_count": blocked_count,
        "success_rate": round((success_count / total) * 100, 1) if total > 0 else 0.0,
        "failure_rate": round(((failed_count + blocked_count) / total) * 100, 1) if total > 0 else 0.0,
        "avg_delay_seconds": avg_delay,
        "timeline": timeline,
        "event_breakdown": event_breakdown,
    }


def clear_all_data(db_path: str) -> None:
    """Clear all rows from application tables (useful for resetting demo state)."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            DELETE FROM audit_logs;
            DELETE FROM request_windows;
            DELETE FROM suspicious_ips;
            DELETE FROM ip_tracking;
            DELETE FROM login_attempts;
            DELETE FROM users;
            """
        )
