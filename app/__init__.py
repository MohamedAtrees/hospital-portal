import secrets
from datetime import timedelta
from pathlib import Path

from flask import Flask, render_template
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.exceptions import SecurityError

from . import admin, auth, db, doctor, patient, security

csrf = CSRFProtect()


def load_secret_key(instance_path):
    """Create a random signing key on first run. It lives outside the source code."""
    key_file = Path(instance_path) / "secret_key"
    if not key_file.exists():
        key_file.write_text(secrets.token_hex(32), encoding="ascii")
    return key_file.read_text(encoding="ascii").strip()


def create_app(test_config=None, https=True):
    app = Flask(__name__, instance_path=str(Path(__file__).parent.parent / "instance"))
    app.config.update(
        DATABASE=str(Path(app.instance_path) / "hospital.db"),
        # Session cookie: unreadable from JavaScript, not sent cross-site, HTTPS only.
        SESSION_COOKIE_NAME="__Host-session" if https else "session",
        SESSION_COOKIE_SECURE=https,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=64 * 1024,
        TRUSTED_HOSTS=["localhost", "127.0.0.1"],
        # Turn on only for a real domain: on localhost it would affect other projects.
        ENABLE_HSTS=False,
    )
    if test_config:
        app.config.update(test_config)
    if not app.config.get("SECRET_KEY"):
        Path(app.instance_path).mkdir(exist_ok=True)
        app.config["SECRET_KEY"] = load_secret_key(app.instance_path)

    csrf.init_app(app)
    app.teardown_appcontext(db.close_db)
    app.before_request(security.load_current_user)
    app.after_request(security.set_security_headers)

    for module in (auth, patient, doctor, admin):
        app.register_blueprint(module.bp)

    register_error_pages(app)

    with app.app_context():
        db.init_db()
    return app


def register_error_pages(app):
    pages = {
        400: ("Bad request", "The server could not understand that request."),
        403: ("Access denied", "Your account does not have permission to open this page."),
        404: ("Page not found", "This page does not exist, or it is not available to you."),
        405: ("Not allowed", "That action is not available here."),
        413: ("Too much data", "The form you sent is too large."),
        500: ("Something went wrong", "The problem is on our side. Please try again."),
    }

    def make_handler(code, title, message):
        def handler(_error):
            return render_template("error.html", code=code, title=title, message=message), code
        return handler

    for code, (title, message) in pages.items():
        app.register_error_handler(code, make_handler(code, title, message))

    @app.errorhandler(CSRFError)
    def csrf_failed(_error):
        return render_template(
            "error.html", code=400, title="Form expired",
            message="Go back, reload the page, and send the form again.",
        ), 400

    @app.errorhandler(SecurityError)
    def untrusted_host(_error):
        # Plain text: no links can be built for a host name we do not trust.
        return "Bad request", 400, {"Content-Type": "text/plain; charset=utf-8"}
