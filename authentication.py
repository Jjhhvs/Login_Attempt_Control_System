"""Authentication and password security module.

Provides:
- Password hashing and constant-time verification using Werkzeug
  (with a Werkzeug-compatible PBKDF2-HMAC-SHA256 fallback if Werkzeug is not yet installed)
- Sample account seeding for educational testing
- Login authentication integrated with lockout, rate limiting, suspicious IP detection, and audit logging
- User registration with input and password strength validation
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import string
import time
from dataclasses import dataclass
from typing import Callable

try:
    from werkzeug.security import check_password_hash as _wz_check_password_hash
    from werkzeug.security import generate_password_hash as _wz_generate_password_hash

    USING_WERKZEUG = True
except ImportError:  # pragma: no cover - used only when Werkzeug is not installed
    _wz_check_password_hash = None
    _wz_generate_password_hash = None
    USING_WERKZEUG = False

import database
from security import SecurityManager, format_duration

PBKDF2_ALGORITHM = "sha256"
PBKDF2_ITERATIONS = 310_000
SALT_LENGTH = 16
SALT_ALPHABET = string.ascii_letters + string.digits
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

# Sample accounts created automatically for educational simulation and testing
SAMPLE_USERS: tuple[tuple[str, str, str], ...] = (
    ("alice", "AlicePass123!", "user"),
    ("bob", "BobSecure456!", "user"),
    ("charlie", "CharlieNet789!", "user"),
    ("admin", "AdminVault#2026", "admin"),
)


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Hash a plaintext password using Werkzeug PBKDF2-HMAC-SHA256 with a random salt."""
    method = f"pbkdf2:{PBKDF2_ALGORITHM}:{iterations}"
    if USING_WERKZEUG and _wz_generate_password_hash is not None:
        return _wz_generate_password_hash(password, method=method, salt_length=SALT_LENGTH)

    salt = "".join(secrets.choice(SALT_ALPHABET) for _ in range(SALT_LENGTH))
    derived = hashlib.pbkdf2_hmac(
        PBKDF2_ALGORITHM,
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    )
    return f"{method}${salt}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored hash in constant time."""
    if USING_WERKZEUG and _wz_check_password_hash is not None:
        return _wz_check_password_hash(stored_hash, password)

    try:
        method_part, salt, hash_hex = stored_hash.split("$", 2)
        parts = method_part.split(":")
        if len(parts) < 2 or parts[0] != "pbkdf2" or parts[1] != PBKDF2_ALGORITHM:
            return False
        iterations = int(parts[2]) if len(parts) > 2 else PBKDF2_ITERATIONS
        expected_hash = bytes.fromhex(hash_hex)
    except (ValueError, TypeError):
        return False

    candidate_hash = hashlib.pbkdf2_hmac(
        PBKDF2_ALGORITHM,
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    )
    return hmac.compare_digest(candidate_hash, expected_hash)


# Precomputed dummy hash used to keep response timing uniform for unknown usernames
_DUMMY_HASH = hash_password("DummyTimingProtection!99", iterations=100_000)


@dataclass(frozen=True)
class AuthResult:
    """Structured authentication outcome returned to Flask routes and APIs."""

    success: bool
    status_code: int
    code: str
    message: str
    username: str
    ip_address: str
    role: str = "user"
    failed_attempts: int = 0
    remaining_attempts: int = 5
    is_locked: bool = False
    locked_until: float | None = None
    remaining_lock_seconds: int = 0
    delay_applied: float = 0.0
    retry_after_seconds: int = 0


@dataclass(frozen=True)
class RegisterResult:
    """Structured user registration outcome."""

    success: bool
    status_code: int
    message: str
    username: str


def seed_sample_users(
    db_path: str = database.DEFAULT_DB_PATH,
    now_ts: float | None = None,
) -> list[str]:
    """Create default educational demo accounts if they do not exist yet."""
    created: list[str] = []
    ts = now_ts if now_ts is not None else time.time()
    for username, password, role in SAMPLE_USERS:
        if database.get_user(db_path, username) is None:
            database.create_user(
                db_path=db_path,
                username=username,
                password_hash=hash_password(password),
                role=role,
                now_ts=ts,
            )
            created.append(username)
    return created


class AuthService:
    """Coordinates credential verification with brute-force defense controls."""

    def __init__(
        self,
        db_path: str = database.DEFAULT_DB_PATH,
        security_manager: SecurityManager | None = None,
        now_fn: Callable[[], float] = time.time,
    ) -> None:
        self.db_path = db_path
        self.now_fn = now_fn
        self.security = security_manager or SecurityManager(
            db_path=db_path,
            now_fn=now_fn,
        )

    def authenticate(
        self,
        username: str,
        password: str,
        ip_address: str = "127.0.0.1",
    ) -> AuthResult:
        """Authenticate a user while enforcing rate limits, delays, and lockouts."""
        clean_user = (username or "").strip()
        clean_ip = (ip_address or "127.0.0.1").strip()
        now_ts = self.now_fn()

        if not clean_user or not password:
            return AuthResult(
                success=False,
                status_code=400,
                code="MISSING_CREDENTIALS",
                message="Please enter both a username and password.",
                username=clean_user,
                ip_address=clean_ip,
                remaining_attempts=self.security.policy.max_failed_attempts,
            )

        # 1. Check sliding-window IP rate limiting before processing credentials
        rate_status = self.security.check_rate_limit(
            ip_address=clean_ip,
            username=clean_user,
            now_ts=now_ts,
        )
        if not rate_status.allowed:
            return AuthResult(
                success=False,
                status_code=429,
                code="RATE_LIMITED",
                message=(
                    f"Too many login requests from IP {clean_ip}. "
                    f"Please wait {rate_status.retry_after_seconds} seconds before trying again."
                ),
                username=clean_user,
                ip_address=clean_ip,
                retry_after_seconds=rate_status.retry_after_seconds,
            )

        # 2. Check existing account lock status (and auto-unlock if 15 min elapsed)
        lock_status = self.security.get_lock_status(
            username=clean_user,
            ip_address=clean_ip,
            now_ts=now_ts,
        )
        if lock_status.exists and lock_status.is_locked:
            self.security.record_blocked_locked_attempt(
                username=clean_user,
                ip_address=clean_ip,
                remaining_seconds=lock_status.remaining_seconds,
                now_ts=now_ts,
            )
            return AuthResult(
                success=False,
                status_code=423,
                code="ACCOUNT_LOCKED",
                message=(
                    f"Account '{clean_user}' is temporarily locked after repeated failed attempts. "
                    f"Try again in {format_duration(lock_status.remaining_seconds)}."
                ),
                username=clean_user,
                ip_address=clean_ip,
                failed_attempts=lock_status.failed_attempts,
                remaining_attempts=0,
                is_locked=True,
                locked_until=lock_status.locked_until,
                remaining_lock_seconds=lock_status.remaining_seconds,
            )

        # 3. Verify credentials securely
        user = database.get_user(self.db_path, clean_user)
        if user is None:
            verify_password(password, _DUMMY_HASH)
            password_valid = False
        else:
            password_valid = verify_password(password, user["password_hash"])

        # 4. Handle successful authentication
        if password_valid and user is not None:
            self.security.record_successful_login(
                username=clean_user,
                ip_address=clean_ip,
                now_ts=now_ts,
            )
            return AuthResult(
                success=True,
                status_code=200,
                code="LOGIN_SUCCESS",
                message=(
                    f"Welcome back, {clean_user}! Authentication succeeded and "
                    "your failed login counter has been reset."
                ),
                username=clean_user,
                ip_address=clean_ip,
                role=str(user["role"]),
                failed_attempts=0,
                remaining_attempts=self.security.policy.max_failed_attempts,
            )

        # 5. Handle failed authentication
        reason = "Invalid password" if user is not None else "Unknown username"
        outcome = self.security.record_failed_attempt(
            username=clean_user,
            ip_address=clean_ip,
            reason=reason,
            now_ts=now_ts,
        )

        if outcome.is_locked:
            return AuthResult(
                success=False,
                status_code=423,
                code="ACCOUNT_LOCKED",
                message=(
                    f"Authentication failed ({outcome.failed_attempts}/"
                    f"{self.security.policy.max_failed_attempts}). Account '{clean_user}' "
                    f"has been locked for {outcome.lockout_seconds // 60} minutes."
                ),
                username=clean_user,
                ip_address=clean_ip,
                failed_attempts=outcome.failed_attempts,
                remaining_attempts=0,
                is_locked=True,
                locked_until=outcome.locked_until,
                remaining_lock_seconds=outcome.lockout_seconds,
                delay_applied=outcome.delay_applied,
            )

        delay_note = (
            f" Progressive delay: {outcome.delay_applied:.1f}s."
            if outcome.delay_applied > 0
            else ""
        )
        attempts_note = (
            f" {outcome.remaining_attempts} attempt(s) remaining before lockout."
            if user is not None
            else ""
        )
        return AuthResult(
            success=False,
            status_code=401,
            code="INVALID_CREDENTIALS",
            message=f"Invalid username or password.{attempts_note}{delay_note}",
            username=clean_user,
            ip_address=clean_ip,
            failed_attempts=outcome.failed_attempts,
            remaining_attempts=outcome.remaining_attempts,
            is_locked=False,
            delay_applied=outcome.delay_applied,
        )

    def register_user(
        self,
        username: str,
        password: str,
        ip_address: str = "127.0.0.1",
    ) -> RegisterResult:
        """Create a new user account with username/password validation."""
        clean_user = (username or "").strip()
        clean_ip = (ip_address or "127.0.0.1").strip()
        now_ts = self.now_fn()

        if not USERNAME_PATTERN.match(clean_user):
            return RegisterResult(
                success=False,
                status_code=400,
                message=(
                    "Username must be 3-32 characters and contain only letters, "
                    "numbers, dots, underscores, or hyphens."
                ),
                username=clean_user,
            )

        if len(password or "") < 8:
            return RegisterResult(
                success=False,
                status_code=400,
                message="Password must be at least 8 characters long.",
                username=clean_user,
            )

        if database.get_user(self.db_path, clean_user) is not None:
            return RegisterResult(
                success=False,
                status_code=409,
                message=f"Username '{clean_user}' already exists.",
                username=clean_user,
            )

        database.create_user(
            db_path=self.db_path,
            username=clean_user,
            password_hash=hash_password(password),
            role="user",
            now_ts=now_ts,
        )
        self.security.audit_logger.log_event(
            event_type="USER_REGISTERED",
            username=clean_user,
            ip_address=clean_ip,
            status="INFO",
            details="New user account registered.",
            epoch_ts=now_ts,
        )
        return RegisterResult(
            success=True,
            status_code=201,
            message=f"Account '{clean_user}' created successfully. You can now sign in.",
            username=clean_user,
        )
