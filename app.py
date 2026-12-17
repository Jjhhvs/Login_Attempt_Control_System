"""Flask web application for the Login Attempt Control System.

Provides:
- Web login portal (/login) with real-time security feedback & session management
- Account registration page (/register)
- Authenticated user session portal (/account) & logout (/logout)
- Admin security monitoring dashboard (/dashboard) with charts, suspicious IPs & CSV export
- JSON APIs (/api/login, /api/dashboard, /api/export-logs, /api/unlock/<username>, /api/demo-reset)
"""

from __future__ import annotations

import os
import secrets
import time
from datetime import timedelta
from functools import wraps
from typing import Any, Callable

from flask import (
    Flask,
    Response,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

import database
from authentication import SAMPLE_USERS, AuthService, seed_sample_users
from security import (
    DEFAULT_AUDIT_LOG_PATH,
    SecurityManager,
    SecurityPolicy,
    export_audit_logs_csv,
    format_duration,
    format_timestamp,
)


def _get_client_ip() -> str:
    """Resolve the client IP address from the incoming Flask request."""
    forwarded_for = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.remote_addr or "127.0.0.1"


def _is_safe_next_url(target: str | None) -> bool:
    """Ensure redirect targets stay within the local application."""
    if not target:
        return False
    return target.startswith("/") and not target.startswith("//")


def _build_dashboard_payload(
    db_path: str,
    security_manager: SecurityManager,
    now_ts: float,
    event_type: str | None = None,
    search: str | None = None,
) -> dict[str, Any]:
    """Assemble metrics, account statuses, suspicious IPs, stats, and audit logs."""
    security_manager.refresh_expired_locks(now_ts=now_ts)
    metrics = database.get_dashboard_metrics(db_path)

    accounts: list[dict[str, Any]] = []
    for user in database.list_users(db_path):
        is_locked = bool(user["is_locked"])
        locked_until = user["locked_until"]
        remaining_seconds = 0
        if is_locked and locked_until is not None:
            remaining_seconds = max(0, int(round(float(locked_until) - now_ts)))

        accounts.append(
            {
                "username": user["username"],
                "role": user["role"],
                "failed_attempts": int(user["failed_attempts"]),
                "max_attempts": security_manager.policy.max_failed_attempts,
                "is_locked": is_locked,
                "locked_until": locked_until,
                "locked_until_formatted": (
                    format_timestamp(float(locked_until)) if locked_until else None
                ),
                "remaining_seconds": remaining_seconds,
                "remaining_formatted": format_duration(remaining_seconds) if is_locked else "—",
                "last_failed_ip": user["last_failed_ip"] or "—",
                "last_login_at": (
                    format_timestamp(float(user["last_login_at"]))
                    if user["last_login_at"]
                    else "Never"
                ),
                "last_login_ip": user["last_login_ip"] or "—",
            }
        )

    suspicious_ips: list[dict[str, Any]] = []
    for row in database.list_suspicious_ips(db_path, limit=30):
        suspicious_ips.append(
            {
                "ip_address": row["ip_address"],
                "risk_score": int(row["risk_score"]),
                "severity": row["severity"],
                "failed_attempts": int(row["failed_attempts"]),
                "total_attempts": int(row["total_attempts"]),
                "distinct_usernames": int(row["distinct_usernames"]),
                "lockouts_triggered": int(row["lockouts_triggered"]),
                "rate_limits_triggered": int(row["rate_limits_triggered"]),
                "reasons": row["reasons"],
                "last_seen_at": format_timestamp(float(row["last_seen_at"])),
            }
        )

    ip_tracking_rows = []
    for row in database.list_ip_tracking(db_path, limit=30):
        ip_tracking_rows.append(
            {
                "ip_address": row["ip_address"],
                "username": row["username"] or "<empty>",
                "failed_attempts": int(row["failed_attempts"]),
                "total_attempts": int(row["total_attempts"]),
                "last_attempt_at": format_timestamp(float(row["last_attempt_at"])),
            }
        )

    logs = database.get_audit_logs(
        db_path=db_path,
        limit=100,
        event_type=event_type,
        search=search,
    )

    activity_stats = database.get_login_activity_statistics(db_path, now_ts=now_ts)
    recent_attempts = database.get_login_attempts(db_path, limit=20)

    return {
        "metrics": metrics,
        "accounts": accounts,
        "suspicious_ips": suspicious_ips,
        "ip_tracking": ip_tracking_rows,
        "logs": logs,
        "activity_stats": activity_stats,
        "recent_attempts": recent_attempts,
        "policy": {
            "max_failed_attempts": security_manager.policy.max_failed_attempts,
            "lockout_minutes": security_manager.policy.lockout_duration_seconds // 60,
            "rate_limit_max_requests": security_manager.policy.rate_limit_max_requests,
            "rate_limit_window_seconds": security_manager.policy.rate_limit_window_seconds,
            "progressive_delays": list(security_manager.policy.progressive_delays),
        },
        "server_time": format_timestamp(now_ts),
    }


def create_app(
    db_path: str = database.DEFAULT_DB_PATH,
    log_file_path: str = DEFAULT_AUDIT_LOG_PATH,
    policy: SecurityPolicy | None = None,
    now_fn: Callable[[], float] = time.time,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Flask:
    """Application factory creating a configured Flask instance."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("LACS_SECRET_KEY") or secrets.token_hex(32)
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    database.init_db(db_path)
    seed_sample_users(db_path, now_ts=now_fn())

    security_manager = SecurityManager(
        db_path=db_path,
        log_file_path=log_file_path,
        policy=policy,
        now_fn=now_fn,
        sleep_fn=sleep_fn,
    )
    auth_service = AuthService(
        db_path=db_path,
        security_manager=security_manager,
        now_fn=now_fn,
    )

    app.extensions["db_path"] = db_path
    app.extensions["security_manager"] = security_manager
    app.extensions["auth_service"] = auth_service

    def _set_user_session(username: str, role: str, ip_address: str) -> None:
        session.clear()
        session.permanent = True
        session["username"] = username
        session["role"] = role
        session["login_ip"] = ip_address
        session["logged_in_at"] = format_timestamp(now_fn())

    @app.context_processor
    def inject_session_context() -> dict[str, Any]:
        username = session.get("username")
        current_user = (
            {
                "username": username,
                "role": session.get("role", "user"),
                "login_ip": session.get("login_ip", "—"),
                "logged_in_at": session.get("logged_in_at", "—"),
            }
            if username
            else None
        )
        return {
            "current_user": current_user,
            "policy": security_manager.policy,
        }

    def admin_required_page(view_fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view_fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not session.get("username"):
                return redirect(url_for("login_page", next=request.path, auth_required="admin"))
            if session.get("role") != "admin":
                return (
                    render_template(
                        "forbidden.html",
                        required_role="admin",
                        current_role=session.get("role", "user"),
                    ),
                    403,
                )
            return view_fn(*args, **kwargs)

        return wrapper

    def admin_required_api(view_fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view_fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not session.get("username"):
                return jsonify({"success": False, "error": "Authentication required."}), 401
            if session.get("role") != "admin":
                return jsonify({"success": False, "error": "Administrator privileges required."}), 403
            return view_fn(*args, **kwargs)

        return wrapper

    @app.route("/")
    def index():
        if session.get("username"):
            if session.get("role") == "admin":
                return redirect(url_for("dashboard_page"))
            return redirect(url_for("account_page"))
        return redirect(url_for("login_page"))

    @app.route("/login", methods=["GET", "POST"])
    def login_page():
        client_ip = _get_client_ip()
        auth_result = None
        next_url = request.args.get("next") or request.form.get("next") or ""
        auth_required = request.args.get("auth_required", "")

        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            auth_result = auth_service.authenticate(
                username=username,
                password=password,
                ip_address=client_ip,
            )
            if auth_result.success:
                _set_user_session(auth_result.username, auth_result.role, client_ip)
                if _is_safe_next_url(next_url):
                    return redirect(next_url)
                if auth_result.role == "admin":
                    return redirect(url_for("dashboard_page"))
                return redirect(url_for("account_page"))

        return render_template(
            "login.html",
            client_ip=client_ip,
            sample_users=SAMPLE_USERS,
            auth_result=auth_result,
            next_url=next_url if _is_safe_next_url(next_url) else "",
            auth_required=auth_required,
        )

    @app.route("/register", methods=["GET", "POST"])
    def register_page():
        client_ip = _get_client_ip()
        reg_result = None

        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            if password != confirm_password:
                reg_result = {
                    "success": False,
                    "message": "Passwords do not match.",
                }
            else:
                res = auth_service.register_user(
                    username=username,
                    password=password,
                    ip_address=client_ip,
                )
                reg_result = {
                    "success": res.success,
                    "message": res.message,
                }

        return render_template(
            "register.html",
            client_ip=client_ip,
            reg_result=reg_result,
        )

    @app.route("/logout", methods=["GET", "POST"])
    def logout_page():
        username = session.get("username")
        if username:
            security_manager.audit_logger.log_event(
                event_type="LOGOUT",
                username=str(username),
                ip_address=_get_client_ip(),
                status="INFO",
                details="User signed out and session terminated.",
                epoch_ts=now_fn(),
            )
        session.clear()
        return redirect(url_for("login_page"))

    @app.route("/account")
    def account_page():
        username = session.get("username")
        if not username:
            return redirect(url_for("login_page", next=request.path))

        user_record = database.get_user(db_path, str(username))
        if user_record is None:
            session.clear()
            return redirect(url_for("login_page"))

        recent_attempts = database.get_login_attempts(db_path, username=str(username), limit=15)
        last_login_formatted = (
            format_timestamp(float(user_record["last_login_at"]))
            if user_record.get("last_login_at")
            else "Current session"
        )
        return render_template(
            "account.html",
            user_record=user_record,
            last_login_formatted=last_login_formatted,
            recent_attempts=recent_attempts,
        )

    @app.route("/dashboard")
    @admin_required_page
    def dashboard_page():
        event_type = request.args.get("event_type", "ALL")
        search = request.args.get("search", "")
        payload = _build_dashboard_payload(
            db_path=db_path,
            security_manager=security_manager,
            now_ts=now_fn(),
            event_type=event_type,
            search=search,
        )
        return render_template(
            "dashboard.html",
            data=payload,
            selected_event=event_type,
            search_query=search,
        )

    @app.route("/api/login", methods=["POST"])
    def api_login():
        payload = request.get_json(silent=True) or {}
        username = str(payload.get("username", ""))
        password = str(payload.get("password", ""))
        client_ip = _get_client_ip()

        result = auth_service.authenticate(
            username=username,
            password=password,
            ip_address=client_ip,
        )

        redirect_url = None
        if result.success:
            _set_user_session(result.username, result.role, client_ip)
            redirect_url = (
                url_for("dashboard_page") if result.role == "admin" else url_for("account_page")
            )

        response = jsonify(
            {
                "success": result.success,
                "code": result.code,
                "message": result.message,
                "username": result.username,
                "role": result.role,
                "ip_address": result.ip_address,
                "failed_attempts": result.failed_attempts,
                "remaining_attempts": result.remaining_attempts,
                "max_attempts": security_manager.policy.max_failed_attempts,
                "is_locked": result.is_locked,
                "remaining_lock_seconds": result.remaining_lock_seconds,
                "delay_applied": result.delay_applied,
                "retry_after_seconds": result.retry_after_seconds,
                "redirect_url": redirect_url,
            }
        )
        response.status_code = result.status_code
        if result.retry_after_seconds > 0:
            response.headers["Retry-After"] = str(result.retry_after_seconds)
        return response

    @app.route("/api/dashboard", methods=["GET"])
    @admin_required_api
    def api_dashboard():
        event_type = request.args.get("event_type", "ALL")
        search = request.args.get("search", "")
        payload = _build_dashboard_payload(
            db_path=db_path,
            security_manager=security_manager,
            now_ts=now_fn(),
            event_type=event_type,
            search=search,
        )
        return jsonify(payload)

    @app.route("/api/export-logs", methods=["GET"])
    @admin_required_api
    def api_export_logs():
        event_type = request.args.get("event_type", "ALL")
        search = request.args.get("search", "")
        csv_content = export_audit_logs_csv(
            db_path=db_path,
            event_type=event_type,
            search=search,
        )
        return Response(
            csv_content,
            mimetype="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="security_audit_logs.csv"',
            },
        )

    @app.route("/api/unlock/<username>", methods=["POST"])
    @admin_required_api
    def api_unlock_user(username: str):
        admin_username = str(session.get("username", "admin"))
        client_ip = _get_client_ip()
        unlocked = security_manager.manual_unlock_user(
            username=username,
            admin_username=admin_username,
            ip_address=client_ip,
            now_ts=now_fn(),
        )
        if not unlocked:
            return jsonify({"success": False, "message": f"User '{username}' not found."}), 404
        return jsonify({"success": True, "message": f"Account '{username}' unlocked."})

    @app.route("/api/demo-reset", methods=["POST"])
    @admin_required_api
    def api_demo_reset():
        client_ip = _get_client_ip()
        admin_username = str(session.get("username", "system"))
        now_ts = now_fn()
        database.clear_all_data(db_path)
        seed_sample_users(db_path, now_ts=now_ts)
        security_manager.audit_logger.log_event(
            event_type="DEMO_RESET",
            username=admin_username,
            ip_address=client_ip,
            status="INFO",
            details="Demo accounts, suspicious IP flags, and tracking counters were reset from the dashboard.",
            epoch_ts=now_ts,
        )
        return jsonify({"success": True, "message": "Demo environment reset successfully."})

    return app


if __name__ == "__main__":
    application = create_app()
    port = int(os.environ.get("PORT", "5000"))
    print(f"Starting Login Attempt Control System on http://127.0.0.1:{port}")
    application.run(host="127.0.0.1", port=port, debug=False)
