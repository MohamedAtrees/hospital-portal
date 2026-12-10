"""Security controls shared by every page."""
import re
from functools import wraps

from flask import abort, current_app, flash, g, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db

MAX_FAILURES_PER_USER = 5
MAX_FAILURES_PER_IP = 20
LOCKOUT_MINUTES = 15

PASSWORD_MIN, PASSWORD_MAX = 10, 128
COMMON_WORDS = ("password", "qwerty", "123456", "admin", "welcome", "letmein", "hospital")

# Checked when the username does not exist, so both cases take the same time.
DUMMY_HASH = generate_password_hash("no-account-uses-this-value")

CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'none'",
    "style-src 'self'",
    "img-src 'self'",
    "form-action 'self'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
])


# --- Passwords ---------------------------------------------------------------

def password_problems(password, username=""):
    problems = []
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        problems.append(f"Use {PASSWORD_MIN} to {PASSWORD_MAX} characters.")
    if not re.search(r"[a-z]", password) or not re.search(r"[A-Z]", password):
        problems.append("Include an uppercase and a lowercase letter.")
    if not re.search(r"\d", password):
        problems.append("Include a number.")
    if not re.search(r"[^A-Za-z0-9]", password):
        problems.append("Include a symbol.")
    lowered = password.lower()
    if any(word in lowered for word in COMMON_WORDS):
        problems.append("Avoid common words such as 'password' or '123456'.")
    if username and username.lower() in lowered:
        problems.append("Do not include your username.")
    return problems


# --- Login and lockout -------------------------------------------------------

def reserve_login_attempt(username, ip):
    """Count this attempt before checking the password.

    Counting first, in one transaction, means many parallel requests cannot
    slip past the limit. Returns False when the account or address is locked.
    """
    db = get_db()
    window = f"-{LOCKOUT_MINUTES} minutes"
    db.execute("BEGIN IMMEDIATE")
    try:
        by_user = db.execute(
            "SELECT COUNT(*) FROM failed_logins WHERE username = ? AND at > datetime('now', ?)",
            (username, window),
        ).fetchone()[0]
        by_ip = db.execute(
            "SELECT COUNT(*) FROM failed_logins WHERE ip = ? AND at > datetime('now', ?)",
            (ip, window),
        ).fetchone()[0]
        allowed = by_user < MAX_FAILURES_PER_USER and by_ip < MAX_FAILURES_PER_IP
        if allowed:
            db.execute("INSERT INTO failed_logins (username, ip) VALUES (?, ?)", (username, ip))
        db.commit()
    except Exception:
        db.rollback()
        raise
    return allowed


def clear_failed_logins(username):
    db = get_db()
    db.execute("DELETE FROM failed_logins WHERE username = ?", (username,))
    db.commit()


def verify_credentials(username, password):
    user = get_db().execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    stored_hash = user["password_hash"] if user else DUMMY_HASH
    password_ok = check_password_hash(stored_hash, password[:PASSWORD_MAX])
    return user if user and password_ok and user["is_active"] else None


# --- Sessions ----------------------------------------------------------------

def start_session(user):
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["version"] = user["session_version"]


def revoke_sessions(user_id):
    """Make every cookie already issued to this user invalid."""
    db = get_db()
    db.execute("UPDATE users SET session_version = session_version + 1 WHERE id = ?", (user_id,))
    db.commit()


def load_current_user():
    g.user = None
    if request.endpoint == "static" or "user_id" not in session:
        return
    user = get_db().execute(
        "SELECT * FROM users WHERE id = ? AND is_active = 1 AND session_version = ?",
        (session["user_id"], session.get("version")),
    ).fetchone()
    if user is None:
        session.clear()
        return
    g.user = user


# --- Authorization -----------------------------------------------------------

def role_required(*roles):
    """Check the role on the server for every request, whatever the menu shows."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                flash("Please sign in to continue.", "info")
                return redirect(url_for("auth.login"))
            if roles and g.user["role"] not in roles:
                audit("access_denied", request.path)
                abort(403)
            if g.user["must_change_password"] and request.endpoint != "auth.change_password":
                flash("Choose your own password before you continue.", "info")
                return redirect(url_for("auth.change_password"))
            return view(*args, **kwargs)
        return wrapped
    return decorator


# --- Audit log ---------------------------------------------------------------

def audit(action, detail="", actor=None):
    if actor is None:
        actor = g.user["username"] if g.get("user") else "anonymous"
    db = get_db()
    db.execute(
        "INSERT INTO audit_log (actor, action, detail, ip) VALUES (?, ?, ?, ?)",
        (actor, action, detail[:200], request.remote_addr or ""),
    )
    db.commit()


# --- Response headers --------------------------------------------------------

def set_security_headers(response):
    headers = response.headers
    headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Frame-Options"] = "DENY"
    headers["Referrer-Policy"] = "same-origin"
    headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    headers["Cross-Origin-Opener-Policy"] = "same-origin"
    headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if request.endpoint != "static":
        # Medical pages must not stay in the browser cache after sign out.
        headers["Cache-Control"] = "no-store"
    if current_app.config["ENABLE_HSTS"]:
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response
