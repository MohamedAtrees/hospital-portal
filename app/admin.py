"""Account management. Admins have no route to medical reports (least privilege)."""
import sqlite3

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from werkzeug.security import generate_password_hash

from . import security
from .db import get_db, like_pattern
from .security import audit, role_required
from .validation import account_fields, text_field

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.get("/users")
@role_required("admin")
def users():
    search = request.args.get("q", "").strip()[:80]
    pattern = like_pattern(search)
    rows = get_db().execute(
        "SELECT u.id, u.username, u.full_name, u.email, u.role, u.specialty, u.is_active,"
        " (SELECT COUNT(*) FROM failed_logins f WHERE f.username = u.username"
        "  AND f.at > datetime('now', ?)) >= ? AS locked"
        " FROM users u WHERE u.full_name LIKE ? ESCAPE '\\' OR u.username LIKE ? ESCAPE '\\'"
        " ORDER BY u.role, u.full_name",
        (f"-{security.LOCKOUT_MINUTES} minutes", security.MAX_FAILURES_PER_USER,
         pattern, pattern),
    ).fetchall()
    return render_template("admin_users.html", users=rows, search=search)


@bp.route("/doctors/new", methods=["GET", "POST"])
@role_required("admin")
def new_doctor():
    errors = []
    if request.method == "POST":
        full_name, username, email = account_fields(request.form, errors)
        specialty = text_field(request.form, "specialty", "Specialty", errors, 3, 60)
        password = request.form.get("password", "")
        errors += security.password_problems(password, username)
        if not errors:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (username, full_name, email, role, specialty,"
                    " password_hash, must_change_password) VALUES (?, ?, ?, 'doctor', ?, ?, 1)",
                    (username, full_name, email, specialty, generate_password_hash(password)),
                )
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                errors.append("That username or email is already in use.")
            else:
                audit("doctor_created", username)
                flash(f"Account created for {full_name}.", "success")
                return redirect(url_for("admin.users"))
    return render_template("new_doctor.html", errors=errors), 400 if errors else 200


def find_user(user_id):
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None:
        abort(404)
    return user


@bp.post("/users/<int:user_id>/active")
@role_required("admin")
def toggle_active(user_id):
    user = find_user(user_id)
    if user["id"] == g.user["id"]:
        flash("You cannot disable your own account.", "error")
        return redirect(url_for("admin.users"))
    active = 0 if user["is_active"] else 1
    db = get_db()
    db.execute("UPDATE users SET is_active = ? WHERE id = ?", (active, user_id))
    db.commit()
    security.revoke_sessions(user_id)
    audit("account_enabled" if active else "account_disabled", user["username"])
    flash(f"{user['full_name']} was {'enabled' if active else 'disabled'}.", "success")
    return redirect(url_for("admin.users"))


@bp.post("/users/<int:user_id>/unlock")
@role_required("admin")
def unlock(user_id):
    user = find_user(user_id)
    security.clear_failed_logins(user["username"])
    audit("account_unlocked", user["username"])
    flash(f"{user['full_name']} can sign in again.", "success")
    return redirect(url_for("admin.users"))


@bp.get("/audit")
@role_required("admin")
def audit_log():
    entries = get_db().execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("audit.html", entries=entries)
