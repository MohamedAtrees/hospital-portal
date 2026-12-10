import sqlite3

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from . import security
from .db import get_db
from .validation import account_fields

bp = Blueprint("auth", __name__)

HOME_PAGES = {"patient": "patient.home", "doctor": "doctor.home", "admin": "admin.users"}


@bp.get("/")
def index():
    if g.user is None:
        return redirect(url_for("auth.login"))
    return redirect(url_for(HOME_PAGES[g.user["role"]]))


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("auth.index"))
    errors = []
    if request.method == "POST":
        full_name, username, email = account_fields(request.form, errors)
        password = request.form.get("password", "")
        errors += security.password_problems(password, username)
        if password != request.form.get("confirm", ""):
            errors.append("The two passwords do not match.")
        if not errors:
            db = get_db()
            try:
                # The role is fixed here. It is never read from the form.
                db.execute(
                    "INSERT INTO users (username, full_name, email, role, password_hash)"
                    " VALUES (?, ?, ?, 'patient', ?)",
                    (username, full_name, email, generate_password_hash(password)),
                )
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                errors.append("That username or email is already in use.")
            else:
                security.audit("register", actor=username)
                flash("Account created. You can sign in now.", "success")
                return redirect(url_for("auth.login"))
    return render_template("register.html", errors=errors), 400 if errors else 200


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("auth.index"))
    error, status = None, 200
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:30]
        password = request.form.get("password", "")
        if not security.reserve_login_attempt(username, request.remote_addr or ""):
            security.audit("login_blocked", actor=username)
            error = f"Too many failed attempts. Try again in {security.LOCKOUT_MINUTES} minutes."
            status = 429
        elif user := security.verify_credentials(username, password):
            security.clear_failed_logins(username)
            security.start_session(user)
            security.audit("login", actor=user["username"])
            return redirect(url_for("auth.index"))
        else:
            security.audit("login_failed", actor=username)
            # Same message for a wrong username, a wrong password and a disabled account.
            error, status = "Wrong username or password.", 401
    return render_template("login.html", error=error), status


@bp.post("/logout")
@security.role_required()
def logout():
    security.audit("logout")
    security.revoke_sessions(g.user["id"])
    session.clear()
    flash("You are signed out.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/password", methods=["GET", "POST"])
@security.role_required()
def change_password():
    errors = []
    if request.method == "POST":
        current = request.form.get("current", "")
        new = request.form.get("password", "")
        if not check_password_hash(g.user["password_hash"], current[:security.PASSWORD_MAX]):
            errors.append("Your current password is not correct.")
        errors += security.password_problems(new, g.user["username"])
        if new != request.form.get("confirm", ""):
            errors.append("The two new passwords do not match.")
        if new == current:
            errors.append("Choose a password you are not using now.")
        if not errors:
            db = get_db()
            db.execute(
                "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
                (generate_password_hash(new), g.user["id"]),
            )
            db.commit()
            # Sign out every other device, then keep this one signed in.
            security.revoke_sessions(g.user["id"])
            user = db.execute("SELECT * FROM users WHERE id = ?", (g.user["id"],)).fetchone()
            security.start_session(user)
            security.audit("password_changed")
            flash("Password changed. Other devices were signed out.", "success")
            return redirect(url_for("auth.index"))
    return render_template("password.html", errors=errors), 400 if errors else 200
