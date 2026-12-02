"""
Authentication Database & Email OTP Engine
==========================================
- Loads environment variables from local .env file if present
- SQLite persistence (users.db) with PBKDF2/scrypt password hashing via Werkzeug
- Cryptographically random 6-digit Email OTP generation & hashed storage
- Real Email OTP delivery via Resend API, Brevo API, or TLS SMTP
"""

import json
import os
import re
import secrets
import smtplib
import sqlite3
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from werkzeug.security import generate_password_hash, check_password_hash

DB_PATH = os.environ.get("AUTH_DB_PATH", "users.db")
OTP_EXPIRY_MINUTES = 5
OTP_MAX_ATTEMPTS = 5
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def load_local_env(env_path: str = ".env"):
    """Load key=value pairs from .env into os.environ if not already set."""
    if not os.path.exists(env_path):
        return
    with open(env_path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


load_local_env()


def get_db_connection():
    """Return a SQLite connection with row_factory enabled."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_auth_db():
    """Initialize users and otp_codes tables if they do not exist."""
    conn = get_db_connection()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'analyst',
                is_verified INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                last_login_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS otp_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL,
                purpose TEXT NOT NULL,
                otp_hash TEXT NOT NULL,
                pending_name TEXT,
                pending_password_hash TEXT,
                attempts INTEGER NOT NULL DEFAULT 0,
                used INTEGER NOT NULL DEFAULT 0,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def is_valid_email(email: str) -> bool:
    return bool(email and EMAIL_REGEX.match(email.strip()))


def get_user_by_email(email: str):
    conn = get_db_connection()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE lower(email) = lower(?)",
            (email.strip(),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def verify_user_password(email: str, password: str):
    """Verify email + password against the hashed credential in SQLite."""
    user = get_user_by_email(email)
    if not user:
        return None, "No account found with that email address."
    if not check_password_hash(user["password_hash"], password):
        return None, "Incorrect password. Please try again."
    if not user["is_verified"]:
        return None, "Account email is not verified. Please complete OTP verification."

    conn = get_db_connection()
    try:
        conn.execute(
            "UPDATE users SET last_login_at = ? WHERE id = ?",
            (datetime.now(timezone.utc).isoformat(), user["id"]),
        )
        conn.commit()
    finally:
        conn.close()
    return user, None


def _build_otp_html(otp_code: str, action_label: str) -> str:
    return (
        "<div style=\"font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; "
        "background:#060405; color:#FFF0DC; padding:32px; border-radius:12px; max-width:460px;\">"
        "<div style=\"font-size:12px; letter-spacing:0.12em; color:#e6d5c1; text-transform:uppercase;\">AIRS // CYBER-OPS</div>"
        f"<h2 style=\"margin:10px 0 6px; color:#FFF0DC; font-size:20px;\">{action_label}</h2>"
        "<p style=\"color:#c9b8a8; font-size:14px; line-height:1.5;\">"
        "Use the 6-digit verification code below to complete authentication. It expires in 5 minutes.</p>"
        "<div style=\"margin:20px 0; padding:16px; background:#0e090b; border:1px solid #790B13; "
        "border-radius:10px; text-align:center; font-family:monospace; font-size:28px; "
        f"font-weight:700; letter-spacing:8px; color:#FFF0DC;\">{otp_code}</div>"
        "<p style=\"color:#9c8a7e; font-size:12px;\">If you did not request this code, you can safely ignore this email.</p>"
        "</div>"
    )


def _send_via_resend(api_key: str, from_email: str, to_email: str, subject: str, html_body: str):
    payload = json.dumps({
        "from": from_email,
        "to": [to_email],
        "subject": subject,
        "html": html_body,
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://api.resend.com/emails",
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "AIRS-SecOps/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if 200 <= resp.status < 300:
                return True, f"Verification code sent to {to_email}."
            return False, f"Resend API returned status {resp.status}."
    except urllib.error.HTTPError as err:
        detail = err.read().decode("utf-8", errors="ignore")
        return False, f"Resend delivery error ({err.code}): {detail[:180]}"
    except Exception as exc:
        return False, f"Resend request failed: {exc}"


def _send_via_brevo(api_key: str, from_email: str, to_email: str, subject: str, html_body: str):
    sender_name = os.environ.get("EMAIL_FROM_NAME", "AIRS SecOps")
    payload = json.dumps({
        "sender": {"name": sender_name, "email": from_email},
        "to": [{"email": to_email}],
        "subject": subject,
        "htmlContent": html_body,
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=payload,
        headers={
            "api-key": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if 200 <= resp.status < 300:
                return True, f"Verification code sent to {to_email}."
            return False, f"Brevo API returned status {resp.status}."
    except urllib.error.HTTPError as err:
        detail = err.read().decode("utf-8", errors="ignore")
        return False, f"Brevo delivery error ({err.code}): {detail[:180]}"
    except Exception as exc:
        return False, f"Brevo request failed: {exc}"


def _send_via_smtp(recipient_email: str, subject: str, text_body: str, html_body: str):
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASS", "").strip()
    smtp_from = os.environ.get("SMTP_FROM", smtp_user).strip()

    if not (smtp_host and smtp_user and smtp_pass):
        return False, None

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_from
    msg["To"] = recipient_email
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
            server.starttls()
            server.login(smtp_user, smtp_pass)
            server.send_message(msg)
        return True, f"Verification code sent to {recipient_email}."
    except Exception as exc:
        return False, f"SMTP delivery error: {exc}"


def send_otp_email(recipient_email: str, otp_code: str, purpose: str):
    """
    Dispatch OTP email using the first configured provider:
    1. Resend API (RESEND_API_KEY)
    2. Brevo API (BREVO_API_KEY)
    3. Standard TLS SMTP (SMTP_HOST + SMTP_USER + SMTP_PASS)
    """
    load_local_env()
    action_label = "Sign-Up Verification" if purpose == "signup" else "Sign-In Verification"
    subject = f"AIRS // Your {action_label} Code: {otp_code}"
    html_body = _build_otp_html(otp_code, action_label)
    text_body = (
        f"AIRS Autonomous Incident Response System\n\n"
        f"Your 6-digit {action_label} code is: {otp_code}\n"
        f"This code expires in {OTP_EXPIRY_MINUTES} minutes.\n"
    )

    resend_key = os.environ.get("RESEND_API_KEY", "").strip()
    if resend_key:
        from_email = os.environ.get("EMAIL_FROM", "AIRS Security <onboarding@resend.dev>").strip()
        return _send_via_resend(resend_key, from_email, recipient_email, subject, html_body)

    brevo_key = os.environ.get("BREVO_API_KEY", "").strip()
    if brevo_key:
        from_email = os.environ.get("EMAIL_FROM", "").strip()
        if not from_email:
            return False, "EMAIL_FROM is required in .env when using Brevo."
        return _send_via_brevo(brevo_key, from_email, recipient_email, subject, html_body)

    smtp_ok, smtp_msg = _send_via_smtp(recipient_email, subject, text_body, html_body)
    if smtp_msg is not None:
        return smtp_ok, smtp_msg

    return False, (
        "Email OTP provider is not configured. Add RESEND_API_KEY, BREVO_API_KEY, "
        "or SMTP credentials to your .env file."
    )


def create_and_send_otp(
    email: str,
    purpose: str,
    full_name: str = None,
    password: str = None,
):
    """
    Generate a 6-digit OTP, store its hash in SQLite, and dispatch via configured email provider.
    purpose: 'signup' | 'signin'
    """
    email = email.strip().lower()
    if not is_valid_email(email):
        return {"ok": False, "error": "Please enter a valid email address."}

    existing = get_user_by_email(email)

    if purpose == "signup":
        if existing and existing["is_verified"]:
            return {"ok": False, "error": "An account with this email already exists. Please sign in."}
        if not full_name or len(full_name.strip()) < 2:
            return {"ok": False, "error": "Please enter your full name (at least 2 characters)."}
        if not password or len(password) < 8:
            return {"ok": False, "error": "Password must be at least 8 characters long."}
        pending_pw_hash = generate_password_hash(password)
        pending_name = full_name.strip()
    elif purpose == "signin":
        if not existing:
            return {"ok": False, "error": "No registered account found for this email. Please sign up first."}
        pending_pw_hash = None
        pending_name = existing["full_name"]
    else:
        return {"ok": False, "error": "Invalid OTP purpose."}

    otp_code = f"{secrets.randbelow(900000) + 100000}"
    otp_hash = generate_password_hash(otp_code)
    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(minutes=OTP_EXPIRY_MINUTES)).isoformat()

    sent_ok, delivery_msg = send_otp_email(email, otp_code, purpose)
    if not sent_ok:
        return {"ok": False, "error": delivery_msg}

    conn = get_db_connection()
    try:
        conn.execute(
            "UPDATE otp_codes SET used = 1 WHERE lower(email) = lower(?) AND purpose = ? AND used = 0",
            (email, purpose),
        )
        conn.execute(
            """
            INSERT INTO otp_codes (
                email, purpose, otp_hash, pending_name, pending_password_hash,
                attempts, used, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?)
            """,
            (
                email,
                purpose,
                otp_hash,
                pending_name,
                pending_pw_hash,
                expires_at,
                now.isoformat(),
            ),
        )
        conn.commit()
    finally:
        conn.close()

    return {
        "ok": True,
        "message": delivery_msg,
        "expires_in_seconds": OTP_EXPIRY_MINUTES * 60,
    }


def verify_otp_and_authenticate(email: str, otp_code: str, purpose: str):
    """
    Verify a 6-digit OTP against SQLite.
    - For 'signup': creates (or verifies) the user record with hashed password.
    - For 'signin': updates last_login_at and returns the user record.
    Returns (user_dict, error_message).
    """
    email = email.strip().lower()
    otp_code = (otp_code or "").strip()

    if not re.fullmatch(r"\d{6}", otp_code):
        return None, "Please enter the complete 6-digit verification code."

    conn = get_db_connection()
    try:
        row = conn.execute(
            """
            SELECT * FROM otp_codes
            WHERE lower(email) = lower(?) AND purpose = ? AND used = 0
            ORDER BY id DESC LIMIT 1
            """,
            (email, purpose),
        ).fetchone()

        if not row:
            return None, "No active verification code found. Please request a new OTP."

        record = dict(row)
        expires_at = datetime.fromisoformat(record["expires_at"])
        if datetime.now(timezone.utc) > expires_at:
            conn.execute("UPDATE otp_codes SET used = 1 WHERE id = ?", (record["id"],))
            conn.commit()
            return None, "Verification code has expired. Please request a new OTP."

        if record["attempts"] >= OTP_MAX_ATTEMPTS:
            conn.execute("UPDATE otp_codes SET used = 1 WHERE id = ?", (record["id"],))
            conn.commit()
            return None, "Too many failed attempts. Please request a new OTP."

        if not check_password_hash(record["otp_hash"], otp_code):
            new_attempts = record["attempts"] + 1
            conn.execute(
                "UPDATE otp_codes SET attempts = ? WHERE id = ?",
                (new_attempts, record["id"]),
            )
            conn.commit()
            remaining = OTP_MAX_ATTEMPTS - new_attempts
            return None, f"Invalid OTP code. {remaining} attempt(s) remaining."

        # OTP is valid - mark as used
        conn.execute("UPDATE otp_codes SET used = 1 WHERE id = ?", (record["id"],))
        now_iso = datetime.now(timezone.utc).isoformat()

        if purpose == "signup":
            existing = conn.execute(
                "SELECT * FROM users WHERE lower(email) = lower(?)", (email,)
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE users
                    SET full_name = ?, password_hash = ?, is_verified = 1, last_login_at = ?
                    WHERE id = ?
                    """,
                    (record["pending_name"], record["pending_password_hash"], now_iso, existing["id"]),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO users (full_name, email, password_hash, role, is_verified, created_at, last_login_at)
                    VALUES (?, ?, ?, 'analyst', 1, ?, ?)
                    """,
                    (record["pending_name"], email, record["pending_password_hash"], now_iso, now_iso),
                )
            conn.commit()
        else:
            conn.execute(
                "UPDATE users SET last_login_at = ? WHERE lower(email) = lower(?)",
                (now_iso, email),
            )
            conn.commit()

        user_row = conn.execute(
            "SELECT id, full_name, email, role, is_verified, created_at, last_login_at FROM users WHERE lower(email) = lower(?)",
            (email,),
        ).fetchone()
        return (dict(user_row) if user_row else None), None
    finally:
        conn.close()
