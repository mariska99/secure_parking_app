"""Secure Containerized Parking Check-In Application (POST /parkings).

Implements authentication, Role-Based Access Control (RBAC), least privilege,
environment-based secret management, strict input validation, parameterized SQLite
queries, CSRF protection, security headers, and audit logging.
"""

from __future__ import annotations

import base64
import functools
import hmac
import math
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

TARIF_DEFAULT: dict[str, int] = {
    "Mobil": 3000,
    "Motor": 2000,
    "Truk": 6000,
}

PLAT_PATTERN = re.compile(r"^[A-Z0-9 -]{3,15}$")
TIME_HHMM_PATTERN = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def load_local_env(env_path: str) -> None:
    """Load key=value pairs from a local .env file without overriding existing env vars."""
    if not os.path.isfile(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key:
                os.environ.setdefault(key, value)


load_local_env(os.path.join(BASE_DIR, ".env"))


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _local_hhmm() -> str:
    return datetime.now().strftime("%H:%M")


def parse_duration_hours(jam_masuk: str, jam_keluar: str) -> float:
    """Calculate parking duration in rounded-up whole hours (minimum 1.0)."""
    for fmt in ("%H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            t1 = datetime.strptime(jam_masuk, fmt)
            t2 = datetime.strptime(jam_keluar, fmt)
            diff_hours = (t2 - t1).total_seconds() / 3600.0
            if diff_hours < 0 and fmt == "%H:%M":
                diff_hours += 24.0
            return float(max(1, math.ceil(diff_hours))) if diff_hours > 0 else 1.0
        except ValueError:
            continue
    return 1.0


def validate_parking_payload(
    plat_raw: Any,
    jenis_raw: Any,
    jam_masuk_raw: Any,
    tarif_raw: Any,
) -> tuple[str, str, str, int]:
    """Validate and sanitize POST /parkings (Catatan Kendaraan Masuk) fields."""
    plat_nomor = str(plat_raw or "").strip().upper()
    if not PLAT_PATTERN.match(plat_nomor):
        raise ValueError(
            "Plat nomor harus 3-15 karakter (huruf, angka, spasi, atau tanda hubung)."
        )

    jenis_kendaraan = str(jenis_raw or "Mobil").strip().title()
    if jenis_kendaraan not in TARIF_DEFAULT:
        raise ValueError("Jenis kendaraan tidak valid (pilih Mobil, Motor, atau Truk).")

    jam_masuk = str(jam_masuk_raw or "").strip()
    if not jam_masuk:
        jam_masuk = _local_hhmm()
    elif not TIME_HHMM_PATTERN.match(jam_masuk):
        raise ValueError("Format jam masuk harus HH:MM (contoh: 08:00).")

    if tarif_raw is None or str(tarif_raw).strip() == "":
        tarif_per_jam = TARIF_DEFAULT[jenis_kendaraan]
    else:
        try:
            tarif_per_jam = int(tarif_raw)
        except (TypeError, ValueError) as exc:
            raise ValueError("Tarif per jam harus berupa angka bulat.") from exc
        if tarif_per_jam <= 0 or tarif_per_jam > 1_000_000:
            raise ValueError("Tarif per jam harus antara Rp1 sampai Rp1.000.000.")

    return plat_nomor, jenis_kendaraan, jam_masuk, tarif_per_jam


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    """Application factory for the Secure Parking Check-In app."""
    app = Flask(__name__, template_folder="templates", static_folder="static")

    secret_key = os.environ.get("FLASK_SECRET_KEY")
    if not secret_key:
        secret_key = secrets.token_hex(32)
        app.logger.warning(
            "FLASK_SECRET_KEY is not set; using an ephemeral runtime key."
        )

    default_db_path = os.path.join(BASE_DIR, "data", "parking.db")
    app.config.from_mapping(
        SECRET_KEY=secret_key,
        DATABASE_PATH=os.environ.get("DATABASE_PATH", default_db_path),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower()
        == "true",
    )

    if test_config:
        app.config.update(test_config)

    init_db(app)
    register_db_teardown(app)
    register_security_hooks(app)
    register_routes(app)
    return app


def get_db() -> sqlite3.Connection:
    """Return a per-request SQLite connection."""
    if "db" not in g:
        db_path = os.path.abspath(
            os.path.join(BASE_DIR, str(g.app_db_path))
            if not os.path.isabs(str(g.app_db_path))
            else str(g.app_db_path)
        )
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


def register_db_teardown(app: Flask) -> None:
    @app.before_request
    def bind_db_path() -> None:
        g.app_db_path = app.config["DATABASE_PATH"]

    @app.teardown_appcontext
    def close_db(exception: BaseException | None = None) -> None:
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()


def init_db(app: Flask) -> None:
    """Create schema and seed environment-configured users and sample parking records."""
    db_cfg = str(app.config["DATABASE_PATH"])
    db_path = db_cfg if os.path.isabs(db_cfg) else os.path.join(BASE_DIR, db_cfg)
    os.makedirs(os.path.dirname(db_path), exist_ok=True)

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('ADMIN', 'USER')),
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS parkings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                plat_nomor TEXT NOT NULL,
                jenis_kendaraan TEXT NOT NULL,
                jam_masuk TEXT NOT NULL,
                jam_keluar TEXT,
                lama_parkir REAL DEFAULT 0,
                tarif_per_jam INTEGER NOT NULL,
                total_biaya INTEGER DEFAULT 0,
                status TEXT DEFAULT 'MASUK' CHECK (status IN ('MASUK', 'SELESAI')),
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                detail TEXT,
                created_at TEXT NOT NULL
            );
            """
        )

        # Seed users strictly from environment variables (no hardcoded passwords).
        seed_specs = [
            (
                os.environ.get("ADMIN_USERNAME"),
                os.environ.get("ADMIN_PASSWORD"),
                "ADMIN",
            ),
            (
                os.environ.get("USER_USERNAME"),
                os.environ.get("USER_PASSWORD"),
                "USER",
            ),
        ]

        now = _utc_now()
        for uname, raw_pw, role in seed_specs:
            if uname and raw_pw:
                existing = conn.execute(
                    "SELECT id FROM users WHERE username = ?", (uname.strip(),)
                ).fetchone()
                if existing is None:
                    conn.execute(
                        "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                        (uname.strip(), generate_password_hash(raw_pw), role, now),
                    )

        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            app.logger.warning(
                "No users in database. Set ADMIN_USERNAME/ADMIN_PASSWORD and "
                "USER_USERNAME/USER_PASSWORD in environment variables or .env file."
            )

        if conn.execute("SELECT COUNT(*) FROM parkings").fetchone()[0] == 0:
            samples = [
                ("B 1234 XYZ", "Mobil", "08:00", "11:00", 3.0, 3000, 9000, "SELESAI", "system", now, now),
                ("B 8888 SED", "Mobil", "09:30", None, 0.0, 3000, 0, "MASUK", "system", now, now),
                ("D 4321 MTR", "Motor", "10:00", None, 0.0, 2000, 0, "MASUK", "system", now, now),
                ("B 9012 LOG", "Truk", "07:15", "10:15", 3.0, 6000, 18000, "SELESAI", "system", now, now),
            ]
            conn.executemany(
                """
                INSERT INTO parkings (
                    plat_nomor, jenis_kendaraan, jam_masuk, jam_keluar,
                    lama_parkir, tarif_per_jam, total_biaya, status,
                    created_by, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                samples,
            )

        conn.commit()
    finally:
        conn.close()


def record_audit_log(
    username: str,
    role: str,
    action: str,
    target: str,
    status: str,
    detail: str = "",
) -> None:
    """Write a security or parking mutation event into the audit_logs table."""
    db = get_db()
    ip_addr = request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
    db.execute(
        """
        INSERT INTO audit_logs (username, role, action, target, status, ip_address, detail, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (username, role, action, target, status, ip_addr, detail, _utc_now()),
    )
    db.commit()


def is_api_request() -> bool:
    """Return True when the caller is a JSON REST API client (e.g., Postman)."""
    accept = request.headers.get("Accept", "")
    return (
        request.is_json
        or request.path.startswith("/api/")
        or ("application/json" in accept and "text/html" not in accept)
        or "Authorization" in request.headers
    )


def resolve_request_identity() -> tuple[str | None, str | None, str]:
    """Resolve authenticated (username, role, auth_source) via Basic Auth or session."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Basic "):
        try:
            decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
            username, password = decoded.split(":", 1)
        except Exception:
            return None, None, "invalid_basic"

        user = get_db().execute(
            "SELECT username, password_hash, role FROM users WHERE username = ?",
            (username.strip(),),
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            return user["username"], user["role"], "basic"
        return None, None, "invalid_basic"

    if session.get("username"):
        return session["username"], session.get("role"), "session"

    return None, None, "none"


def get_csrf_token() -> str:
    """Get or generate a per-session CSRF token."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def verify_csrf_token() -> None:
    """Validate CSRF token on browser form POST requests."""
    expected = session.get("csrf_token", "")
    submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    if not expected or not submitted or not hmac.compare_digest(expected, submitted):
        abort(403, description="CSRF token tidak valid atau kedaluwarsa.")


def register_security_hooks(app: Flask) -> None:
    """Register security headers, template context helpers, and error handlers."""

    @app.context_processor
    def inject_security_context() -> dict[str, Any]:
        return {
            "csrf_token": get_csrf_token,
            "current_user": session.get("username"),
            "current_role": session.get("role"),
        }

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:;"
        )
        if session.get("username") or is_api_request():
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        return response

    @app.errorhandler(403)
    def handle_forbidden(error):
        if is_api_request():
            return jsonify({"status": "error", "error": "ACCESS DENIED", "detail": str(error.description)}), 403
        return (
            render_template(
                "error.html",
                code=403,
                title="403 — ACCESS DENIED",
                message=str(error.description)
                or "Anda tidak memiliki hak akses (Least Privilege / RBAC) untuk membuka halaman atau fitur ini.",
            ),
            403,
        )


def login_required(view):
    """Require an authenticated user via session or HTTP Basic Auth for API requests."""

    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        username, role, auth_source = resolve_request_identity()
        if not username:
            if auth_source == "invalid_basic":
                record_audit_log(
                    username="unknown",
                    role="UNAUTHENTICATED",
                    action="API_AUTH",
                    target=request.path,
                    status="FAILED",
                    detail="Kredensial Basic Auth tidak valid.",
                )
            if is_api_request():
                return jsonify({"status": "error", "error": "Authentication required"}), 401
            flash("Silakan login terlebih dahulu untuk mengakses aplikasi.", "warning")
            return redirect(url_for("login"))

        g.auth_username = username
        g.auth_role = role
        g.auth_source = auth_source
        return view(*args, **kwargs)

    return wrapped


def role_required(required_role: str):
    """Enforce RBAC role check and log denied attempts."""

    def decorator(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            username = getattr(g, "auth_username", None) or session.get("username", "anonymous")
            role = getattr(g, "auth_role", None) or session.get("role", "NONE")
            if role != required_role:
                record_audit_log(
                    username=username,
                    role=role,
                    action="ACCESS_ATTEMPT",
                    target=f"{request.method} {request.path}",
                    status="DENIED",
                    detail=f"Membutuhkan role {required_role}, tetapi user memiliki role {role}.",
                )
                abort(
                    403,
                    description=(
                        f"ACCESS DENIED: Role '{role}' tidak diizinkan mengakses "
                        f"fitur khusus '{required_role}'."
                    ),
                )
            return view(*args, **kwargs)

        return wrapped

    return decorator


def register_routes(app: Flask) -> None:
    """Register web UI and REST API routes for Secure Parking Check-In."""

    @app.route("/health")
    def health():
        return (
            jsonify(
                {
                    "status": "ok",
                    "service": "secure-parking-checkin",
                    "container_ready": True,
                }
            ),
            200,
        )

    @app.route("/")
    def index():
        if session.get("username"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            verify_csrf_token()
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username or not password:
                flash("Username dan password wajib diisi.", "danger")
                return render_template("login.html"), 400

            db = get_db()
            user = db.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            if user and check_password_hash(user["password_hash"], password):
                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]
                session["csrf_token"] = secrets.token_urlsafe(32)

                record_audit_log(
                    username=user["username"],
                    role=user["role"],
                    action="LOGIN",
                    target="/login",
                    status="SUCCESS",
                    detail="Autentikasi berhasil.",
                )
                flash(f"Selamat datang, {user['username']} ({user['role']}).", "success")
                return redirect(url_for("dashboard"))

            record_audit_log(
                username=username or "unknown",
                role="UNAUTHENTICATED",
                action="LOGIN",
                target="/login",
                status="FAILED",
                detail="Username atau password salah.",
            )
            flash("Login gagal: username atau password salah.", "danger")
            return render_template("login.html"), 401

        return render_template("login.html")

    @app.route("/api/login", methods=["POST"])
    def api_login():
        """JSON authentication endpoint for REST API / Postman sessions."""
        data = request.get_json(silent=True) or {}
        username = str(data.get("username", "")).strip()
        password = str(data.get("password", ""))

        if not username or not password:
            return jsonify({"status": "error", "message": "Username dan password wajib diisi."}), 400

        db = get_db()
        user = db.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            csrf_tok = secrets.token_urlsafe(32)
            session["csrf_token"] = csrf_tok

            record_audit_log(
                username=user["username"],
                role=user["role"],
                action="API_LOGIN",
                target="/api/login",
                status="SUCCESS",
                detail="Login API berhasil.",
            )
            return (
                jsonify(
                    {
                        "status": "success",
                        "message": f"Login berhasil sebagai {user['username']} ({user['role']}).",
                        "username": user["username"],
                        "role": user["role"],
                        "csrf_token": csrf_tok,
                    }
                ),
                200,
            )

        record_audit_log(
            username=username or "unknown",
            role="UNAUTHENTICATED",
            action="API_LOGIN",
            target="/api/login",
            status="FAILED",
            detail="Kredensial API salah.",
        )
        return jsonify({"status": "error", "message": "Username atau password salah."}), 401

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        verify_csrf_token()
        username = session.get("username", "unknown")
        role = session.get("role", "NONE")
        record_audit_log(
            username=username,
            role=role,
            action="LOGOUT",
            target="/logout",
            status="SUCCESS",
            detail="User keluar dari sesi.",
        )
        session.clear()
        flash("Anda telah keluar dengan aman.", "info")
        return redirect(url_for("login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        db = get_db()
        search_query = request.args.get("q", "").strip()
        jenis_filter = request.args.get("jenis", "").strip()
        status_filter = request.args.get("status", "").strip()

        sql = "SELECT * FROM parkings WHERE 1=1"
        params: list[Any] = []
        if search_query:
            sql += " AND (plat_nomor LIKE ? OR created_by LIKE ?)"
            pattern = f"%{search_query}%"
            params.extend([pattern, pattern])
        if jenis_filter:
            sql += " AND jenis_kendaraan = ?"
            params.append(jenis_filter)
        if status_filter:
            sql += " AND status = ?"
            params.append(status_filter)
        sql += " ORDER BY id DESC"

        parkings = db.execute(sql, params).fetchall()
        total_parkings = db.execute("SELECT COUNT(*) FROM parkings").fetchone()[0]
        active_parkings = db.execute(
            "SELECT COUNT(*) FROM parkings WHERE status = 'MASUK'"
        ).fetchone()[0]
        finished_parkings = db.execute(
            "SELECT COUNT(*) FROM parkings WHERE status = 'SELESAI'"
        ).fetchone()[0]
        total_revenue = db.execute(
            "SELECT COALESCE(SUM(total_biaya), 0) FROM parkings"
        ).fetchone()[0]

        return render_template(
            "dashboard.html",
            parkings=parkings,
            total_parkings=total_parkings,
            active_parkings=active_parkings,
            finished_parkings=finished_parkings,
            total_revenue=total_revenue,
            tarif_default=TARIF_DEFAULT,
            default_jam_masuk=_local_hhmm(),
            search_query=search_query,
            jenis_filter=jenis_filter,
            status_filter=status_filter,
        )

    @app.route("/parkings", methods=["GET"])
    @login_required
    def list_parkings():
        """Return parking check-in records as JSON for API clients or redirect browser to dashboard."""
        if not is_api_request():
            return redirect(url_for("dashboard"))

        rows = get_db().execute("SELECT * FROM parkings ORDER BY id DESC").fetchall()
        return (
            jsonify(
                {
                    "status": "success",
                    "total": len(rows),
                    "data": [dict(row) for row in rows],
                }
            ),
            200,
        )

    @app.route("/parkings", methods=["POST"])
    @login_required
    @role_required("ADMIN")
    def create_parking():
        """Catat Kendaraan Masuk (POST /parkings) — ADMIN only with validation & audit log."""
        api_mode = is_api_request()
        if api_mode:
            # Session-based API calls must still supply a CSRF token unless using Basic Auth.
            if getattr(g, "auth_source", "") == "session":
                verify_csrf_token()
            payload = request.get_json(silent=True)
            if not payload:
                return (
                    jsonify(
                        {
                            "status": "error",
                            "message": "Request body harus berformat JSON yang valid.",
                        }
                    ),
                    400,
                )
        else:
            verify_csrf_token()
            payload = request.form

        try:
            plat_nomor, jenis_kendaraan, jam_masuk, tarif_per_jam = validate_parking_payload(
                payload.get("plat_nomor"),
                payload.get("jenis_kendaraan"),
                payload.get("jam_masuk"),
                payload.get("tarif_per_jam"),
            )
        except ValueError as exc:
            record_audit_log(
                username=g.auth_username,
                role=g.auth_role,
                action="CREATE_PARKING",
                target="POST /parkings",
                status="FAILED",
                detail=f"Validasi ditolak: {exc}",
            )
            if api_mode:
                return jsonify({"status": "error", "message": str(exc)}), 400
            flash(f"Input kendaraan masuk ditolak: {exc}", "danger")
            return redirect(url_for("dashboard"))

        now = _utc_now()
        db = get_db()
        cursor = db.execute(
            """
            INSERT INTO parkings (
                plat_nomor, jenis_kendaraan, jam_masuk, tarif_per_jam,
                status, created_by, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, 'MASUK', ?, ?, ?)
            """,
            (
                plat_nomor,
                jenis_kendaraan,
                jam_masuk,
                tarif_per_jam,
                g.auth_username,
                now,
                now,
            ),
        )
        db.commit()
        new_id = cursor.lastrowid
        created = dict(
            db.execute("SELECT * FROM parkings WHERE id = ?", (new_id,)).fetchone()
        )

        record_audit_log(
            username=g.auth_username,
            role=g.auth_role,
            action="CREATE_PARKING",
            target="POST /parkings",
            status="SUCCESS",
            detail=f"Catat kendaraan masuk #{new_id}: {plat_nomor} ({jenis_kendaraan}) @ {jam_masuk} Rp{tarif_per_jam}/jam",
        )

        if api_mode:
            return (
                jsonify(
                    {
                        "status": "success",
                        "message": "Kendaraan berhasil dicatat masuk.",
                        "data": created,
                    }
                ),
                201,
            )

        flash(
            f"Kendaraan masuk tercatat: {plat_nomor} ({jenis_kendaraan}, Rp{tarif_per_jam:,}/jam).",
            "success",
        )
        return redirect(url_for("dashboard"))

    @app.route("/parkings/<int:parking_id>", methods=["GET"])
    @login_required
    def get_parking_detail(parking_id: int):
        row = get_db().execute(
            "SELECT * FROM parkings WHERE id = ?", (parking_id,)
        ).fetchone()
        if not row:
            return (
                jsonify(
                    {
                        "status": "error",
                        "message": f"Data parkir ID {parking_id} tidak ditemukan.",
                    }
                ),
                404,
            )
        return jsonify({"status": "success", "data": dict(row)}), 200

    @app.route("/parkings/<int:parking_id>/edit", methods=["POST"])
    @app.route("/parkings/<int:parking_id>", methods=["PUT"])
    @login_required
    @role_required("ADMIN")
    def update_parking(parking_id: int):
        api_mode = is_api_request() or request.method == "PUT"
        if not api_mode or getattr(g, "auth_source", "") == "session":
            verify_csrf_token()

        db = get_db()
        existing = db.execute(
            "SELECT * FROM parkings WHERE id = ?", (parking_id,)
        ).fetchone()
        if not existing:
            if api_mode:
                return jsonify({"status": "error", "message": "Data parkir tidak ditemukan."}), 404
            flash("Data parkir tidak ditemukan.", "warning")
            return redirect(url_for("dashboard"))

        payload = (request.get_json(silent=True) or {}) if request.is_json else request.form
        try:
            plat_nomor, jenis_kendaraan, jam_masuk, tarif_per_jam = validate_parking_payload(
                payload.get("plat_nomor", existing["plat_nomor"]),
                payload.get("jenis_kendaraan", existing["jenis_kendaraan"]),
                payload.get("jam_masuk", existing["jam_masuk"]),
                payload.get("tarif_per_jam", existing["tarif_per_jam"]),
            )
        except ValueError as exc:
            if api_mode:
                return jsonify({"status": "error", "message": str(exc)}), 400
            flash(f"Pembaruan ditolak: {exc}", "danger")
            return redirect(url_for("dashboard"))

        db.execute(
            """
            UPDATE parkings
            SET plat_nomor = ?, jenis_kendaraan = ?, jam_masuk = ?, tarif_per_jam = ?, updated_at = ?
            WHERE id = ?
            """,
            (plat_nomor, jenis_kendaraan, jam_masuk, tarif_per_jam, _utc_now(), parking_id),
        )
        db.commit()

        updated = dict(
            db.execute("SELECT * FROM parkings WHERE id = ?", (parking_id,)).fetchone()
        )
        record_audit_log(
            username=g.auth_username,
            role=g.auth_role,
            action="UPDATE_PARKING",
            target=f"/parkings/{parking_id}",
            status="SUCCESS",
            detail=f"Ubah data parkir #{parking_id} menjadi {plat_nomor} ({jenis_kendaraan}).",
        )

        if api_mode:
            return jsonify({"status": "success", "data": updated}), 200
        flash(f"Data parkir #{parking_id} ({plat_nomor}) berhasil diperbarui.", "success")
        return redirect(url_for("dashboard"))

    @app.route("/parkings/<int:parking_id>/calculate", methods=["POST"])
    @login_required
    @role_required("ADMIN")
    def calculate_parking_bill(parking_id: int):
        api_mode = is_api_request()
        if not api_mode or getattr(g, "auth_source", "") == "session":
            verify_csrf_token()

        db = get_db()
        existing = db.execute(
            "SELECT * FROM parkings WHERE id = ?", (parking_id,)
        ).fetchone()
        if not existing:
            if api_mode:
                return jsonify({"status": "error", "message": "Data parkir tidak ditemukan."}), 404
            flash("Data parkir tidak ditemukan.", "warning")
            return redirect(url_for("dashboard"))

        payload = (request.get_json(silent=True) or {}) if request.is_json else request.form
        jam_keluar = str(payload.get("jam_keluar") or "").strip() or _local_hhmm()
        lama_raw = payload.get("lama_parkir")
        if lama_raw is not None and str(lama_raw).strip() != "":
            try:
                lama_parkir = float(lama_raw)
                if lama_parkir <= 0:
                    raise ValueError
            except ValueError:
                if api_mode:
                    return jsonify({"status": "error", "message": "lama_parkir harus > 0."}), 400
                flash("Lama parkir harus lebih dari 0 jam.", "danger")
                return redirect(url_for("dashboard"))
        else:
            lama_parkir = parse_duration_hours(existing["jam_masuk"], jam_keluar)

        total_biaya = int(lama_parkir * existing["tarif_per_jam"])
        db.execute(
            """
            UPDATE parkings
            SET jam_keluar = ?, lama_parkir = ?, total_biaya = ?, status = 'SELESAI', updated_at = ?
            WHERE id = ?
            """,
            (jam_keluar, lama_parkir, total_biaya, _utc_now(), parking_id),
        )
        db.commit()

        updated = dict(
            db.execute("SELECT * FROM parkings WHERE id = ?", (parking_id,)).fetchone()
        )
        record_audit_log(
            username=g.auth_username,
            role=g.auth_role,
            action="CALCULATE_PARKING",
            target=f"/parkings/{parking_id}/calculate",
            status="SUCCESS",
            detail=f"Checkout #{parking_id} ({existing['plat_nomor']}): {lama_parkir} jam x Rp{existing['tarif_per_jam']} = Rp{total_biaya}",
        )

        if api_mode:
            return jsonify({"status": "success", "total_biaya": total_biaya, "data": updated}), 200
        flash(
            f"Checkout #{parking_id} ({existing['plat_nomor']}): {lama_parkir} jam × Rp{existing['tarif_per_jam']:,} = Rp{total_biaya:,}.",
            "success",
        )
        return redirect(url_for("dashboard"))

    @app.route("/parkings/<int:parking_id>/delete", methods=["POST"])
    @app.route("/parkings/<int:parking_id>", methods=["DELETE"])
    @login_required
    @role_required("ADMIN")
    def delete_parking(parking_id: int):
        api_mode = is_api_request() or request.method == "DELETE"
        if not api_mode or getattr(g, "auth_source", "") == "session":
            verify_csrf_token()

        db = get_db()
        existing = db.execute(
            "SELECT id, plat_nomor FROM parkings WHERE id = ?", (parking_id,)
        ).fetchone()
        if not existing:
            if api_mode:
                return jsonify({"status": "error", "message": "Data parkir tidak ditemukan."}), 404
            flash("Data parkir tidak ditemukan.", "warning")
            return redirect(url_for("dashboard"))

        db.execute("DELETE FROM parkings WHERE id = ?", (parking_id,))
        db.commit()

        record_audit_log(
            username=g.auth_username,
            role=g.auth_role,
            action="DELETE_PARKING",
            target=f"/parkings/{parking_id}",
            status="SUCCESS",
            detail=f"Hapus catatan parkir #{parking_id} ({existing['plat_nomor']}).",
        )

        if api_mode:
            return jsonify({"status": "success", "deleted_id": parking_id}), 200
        flash(f"Catatan parkir #{parking_id} ({existing['plat_nomor']}) berhasil dihapus.", "info")
        return redirect(url_for("dashboard"))

    @app.route("/admin")
    @login_required
    @role_required("ADMIN")
    def admin_panel():
        db = get_db()
        users = db.execute(
            "SELECT id, username, role, created_at FROM users ORDER BY id ASC"
        ).fetchall()
        audit_logs = db.execute(
            "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50"
        ).fetchall()
        total_parkings = db.execute("SELECT COUNT(*) FROM parkings").fetchone()[0]
        denied_count = db.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE status = 'DENIED'"
        ).fetchone()[0]
        failed_logins = db.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE action IN ('LOGIN', 'API_LOGIN') AND status = 'FAILED'"
        ).fetchone()[0]

        record_audit_log(
            username=g.auth_username,
            role=g.auth_role,
            action="VIEW_ADMIN",
            target="/admin",
            status="SUCCESS",
            detail="Membuka panel administrator.",
        )

        return render_template(
            "admin.html",
            users=users,
            audit_logs=audit_logs,
            total_parkings=total_parkings,
            denied_count=denied_count,
            failed_logins=failed_logins,
        )

    @app.route("/admin/users", methods=["POST"])
    @login_required
    @role_required("ADMIN")
    def admin_create_user():
        verify_csrf_token()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "USER").upper()

        if len(username) < 3 or len(username) > 32 or not username.isalnum():
            flash("Username harus alfanumerik 3-32 karakter.", "danger")
            return redirect(url_for("admin_panel"))
        if len(password) < 8:
            flash("Password minimal 8 karakter (Password Policy).", "danger")
            return redirect(url_for("admin_panel"))
        if role not in ("ADMIN", "USER"):
            flash("Role tidak valid.", "danger")
            return redirect(url_for("admin_panel"))

        db = get_db()
        if db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
            flash(f"Username '{username}' sudah terdaftar.", "warning")
            return redirect(url_for("admin_panel"))

        db.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, generate_password_hash(password), role, _utc_now()),
        )
        db.commit()

        record_audit_log(
            username=g.auth_username,
            role=g.auth_role,
            action="CREATE_USER",
            target="/admin/users",
            status="SUCCESS",
            detail=f"Membuat user baru '{username}' dengan role {role}.",
        )
        flash(f"User '{username}' ({role}) berhasil dibuat.", "success")
        return redirect(url_for("admin_panel"))

    @app.route("/admin/parkings/clear", methods=["POST"])
    @login_required
    @role_required("ADMIN")
    def admin_clear_parkings():
        verify_csrf_token()
        db = get_db()
        db.execute("DELETE FROM parkings")
        db.commit()

        record_audit_log(
            username=g.auth_username,
            role=g.auth_role,
            action="CLEAR_PARKINGS",
            target="/admin/parkings/clear",
            status="SUCCESS",
            detail="Seluruh data catatan kendaraan masuk dibersihkan oleh admin.",
        )
        flash("Seluruh data parkir telah dihapus.", "info")
        return redirect(url_for("admin_panel"))


app = create_app()

if __name__ == "__main__":
    host = os.environ.get("FLASK_HOST", "0.0.0.0")
    if os.environ.get("RUNNING_IN_DOCKER") == "true":
        port = 5000
    else:
        port = int(os.environ.get("FLASK_PORT", "5003"))
    app.run(host=host, port=port, debug=False)
