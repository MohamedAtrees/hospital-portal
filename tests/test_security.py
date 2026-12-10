"""Each test proves one protection listed in the README."""
import re
import sqlite3
from datetime import date, timedelta

import pytest
from werkzeug.security import generate_password_hash

from app import create_app
from app.db import get_db

BASE = "https://localhost"
PASSWORD = "Blue-Lamp-4729"  # exists only in the throwaway test database


@pytest.fixture
def app(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-only",
        "DATABASE": str(tmp_path / "test.db"),
    })
    with app.app_context():
        db = get_db()
        people = [(1, "boss", "admin"), (2, "doc1", "doctor"), (3, "doc2", "doctor"),
                  (4, "pat1", "patient"), (5, "pat2", "patient")]
        for user_id, name, role in people:
            db.execute(
                "INSERT INTO users (id, username, full_name, email, role, specialty, password_hash)"
                " VALUES (?, ?, ?, ?, ?, 'General', ?)",
                (user_id, name, f"Person {name}", f"{name}@example.test", role,
                 generate_password_hash(PASSWORD)),
            )
        today = date.today().isoformat()
        db.execute("INSERT INTO appointments VALUES (1, 4, 2, ?, '09:00', 'Cough', 'completed', ?)", (today, today))
        db.execute("INSERT INTO appointments VALUES (2, 5, 2, ?, '10:00', 'Fever', 'booked', ?)", (today, today))
        db.execute("INSERT INTO reports VALUES (1, 1, 4, 2, 'Chest', 'Private finding', 'Rest', ?)", (today,))
        db.commit()
    return app


def token(client, path="/login"):
    html = client.get(path, base_url=BASE).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def post(client, path, form_path=None, **data):
    data["csrf_token"] = token(client, form_path or path)
    return client.post(path, data=data, base_url=BASE, headers={"Referer": BASE + "/"})


def get(client, path):
    return client.get(path, base_url=BASE)


def login(app, username, password=PASSWORD):
    client = app.test_client()
    response = post(client, "/login", username=username, password=password)
    return client, response


def query(app, sql, *values):
    with app.app_context():
        return get_db().execute(sql, values).fetchall()


# --- Passwords and login

def test_passwords_are_stored_as_salted_hashes(app):
    hashes = [row[0] for row in query(app, "SELECT password_hash FROM users")]
    assert all(h.startswith("scrypt:") for h in hashes)
    assert len(set(hashes)) == len(hashes)


@pytest.mark.parametrize("weak", ["short-A1", "alllowercase-1", "NoNumbers-here", "NoSymbol12345", "Password-2024"])
def test_weak_passwords_are_refused(app, weak):
    response = post(app.test_client(), "/register", full_name="New Person", username="newbie",
                    email="new@example.test", password=weak, confirm=weak)
    assert response.status_code == 400
    assert not query(app, "SELECT 1 FROM users WHERE username = 'newbie'")


def test_registration_cannot_choose_a_role(app):
    response = post(app.test_client(), "/register", full_name="New Person", username="newbie",
                    email="new@example.test", password=PASSWORD, confirm=PASSWORD, role="admin")
    assert response.status_code == 302
    assert query(app, "SELECT role FROM users WHERE username = 'newbie'")[0][0] == "patient"


def test_login_error_does_not_reveal_which_usernames_exist(app):
    _, known = login(app, "pat1", "wrong")
    _, unknown = login(app, "nobody", "wrong")
    assert known.status_code == unknown.status_code == 401
    assert b"Wrong username or password." in known.data
    assert b"Wrong username or password." in unknown.data


def test_account_locks_after_five_failures_and_admin_can_unlock(app):
    for _ in range(5):
        assert login(app, "pat1", "wrong")[1].status_code == 401
    assert login(app, "PAT1")[1].status_code == 429  # right password, still locked
    assert login(app, "pat2")[1].status_code == 302  # other people are not affected
    admin, _ = login(app, "boss")
    post(admin, "/admin/users/4/unlock", "/admin/users")
    assert login(app, "pat1")[1].status_code == 302


def test_lockout_ends_after_the_waiting_time(app):
    for _ in range(5):
        login(app, "pat1", "wrong")
    with app.app_context():
        get_db().execute("UPDATE failed_logins SET at = datetime('now', '-16 minutes')")
        get_db().commit()
    assert login(app, "pat1")[1].status_code == 302


# --- Sessions

def test_session_cookie_flags(app):
    _, response = login(app, "pat1")
    cookie = next(c for c in response.headers.getlist("Set-Cookie") if c.startswith("__Host-session="))
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_old_cookie_is_useless_after_sign_out(app):
    client, _ = login(app, "pat1")
    stolen = client.get_cookie("__Host-session").value
    post(client, "/logout", "/patient/")
    thief = app.test_client()
    thief.set_cookie("__Host-session", stolen, secure=True)
    assert get(thief, "/patient/").status_code == 302


def test_password_change_signs_out_other_devices(app):
    here, _ = login(app, "pat1")
    other, _ = login(app, "pat1")
    new = "Green-Chair-8812"
    assert post(here, "/password", current=PASSWORD, password=new, confirm=new).status_code == 302
    assert get(here, "/patient/").status_code == 200
    assert get(other, "/patient/").status_code == 302


def test_disabling_an_account_ends_its_session(app):
    patient, _ = login(app, "pat1")
    admin, _ = login(app, "boss")
    post(admin, "/admin/users/4/active", "/admin/users")
    assert get(patient, "/patient/").status_code == 302
    assert login(app, "pat1")[1].status_code == 401


# --- Authorization

@pytest.mark.parametrize("username, allowed", [("pat1", "/patient/"), ("doc1", "/doctor/"), ("boss", "/admin/users")])
def test_each_role_opens_only_its_own_area(app, username, allowed):
    client, _ = login(app, username)
    for path in ("/patient/", "/doctor/", "/admin/users", "/admin/audit"):
        expected = 200 if path.split("/")[1] == allowed.split("/")[1] else 403
        assert get(client, path).status_code == expected


def test_visitors_are_sent_to_login(app):
    for path in ("/patient/", "/patient/reports/1", "/doctor/", "/admin/users", "/password"):
        response = get(app.test_client(), path)
        assert response.status_code == 302 and response.location == "/login"


def test_reports_open_only_for_their_patient_and_doctor(app):
    assert b"Private finding" in get(login(app, "pat1")[0], "/patient/reports/1").data
    assert b"Private finding" in get(login(app, "doc1")[0], "/doctor/reports/1").data
    assert get(login(app, "pat2")[0], "/patient/reports/1").status_code == 404
    assert get(login(app, "doc2")[0], "/doctor/reports/1").status_code == 404
    admin, _ = login(app, "boss")
    assert get(admin, "/patient/reports/1").status_code == 403
    assert get(admin, "/doctor/reports/1").status_code == 403
    assert len(query(app, "SELECT 1 FROM audit_log WHERE action = 'access_denied'")) == 4


def test_patient_cannot_cancel_someone_elses_visit(app):
    client, _ = login(app, "pat1")
    assert post(client, "/patient/appointments/2/cancel", "/patient/").status_code == 404
    assert query(app, "SELECT status FROM appointments WHERE id = 2")[0][0] == "booked"


def test_doctor_cannot_write_on_another_doctors_visit(app):
    client, _ = login(app, "doc2")
    assert get(client, "/doctor/appointments/2/report").status_code == 404


def test_new_doctor_must_replace_the_temporary_password(app):
    admin, _ = login(app, "boss")
    post(admin, "/admin/doctors/new", full_name="Dr New", username="doc3", email="doc3@example.test",
         specialty="Surgery", password=PASSWORD)
    doctor, _ = login(app, "doc3")
    assert get(doctor, "/doctor/").location == "/password"


# --- Input handling

def test_search_treats_special_characters_as_plain_text(app):
    client, _ = login(app, "doc1")
    assert b"Person pat2" in get(client, "/doctor/?q=pat2").data
    for character in ("%27", "%22", "%25", "_", "%5C"):
        response = get(client, f"/doctor/?q={character}")
        assert response.status_code == 200
        assert b"matches" in response.data  # the "no results" message


def test_markup_typed_by_a_patient_is_shown_as_text(app):
    client, _ = login(app, "pat1")
    tomorrow = (date.today() + timedelta(days=1)).isoformat()
    post(client, "/patient/book", doctor_id=2, date=tomorrow, time="11:00", reason="<b>bold</b>")
    page = get(login(app, "doc1")[0], "/doctor/").data
    assert b"&lt;b&gt;bold&lt;/b&gt;" in page and b"<b>bold</b>" not in page


def test_booking_rules_are_checked_on_the_server(app):
    client, _ = login(app, "pat1")
    tomorrow = (date.today() + timedelta(days=1)).isoformat()
    good = {"doctor_id": 2, "date": tomorrow, "time": "11:00", "reason": "Checkup"}
    for change in ({"date": "2020-01-01"}, {"date": "x"}, {"time": "03:17"}, {"doctor_id": 1}, {"reason": ""}):
        assert post(client, "/patient/book", **{**good, **change}).status_code == 400
    assert post(client, "/patient/book", **good).status_code == 302
    assert post(client, "/patient/book", **good).status_code == 400  # slot already taken


def test_database_refuses_double_booking(app):
    with app.app_context(), pytest.raises(sqlite3.IntegrityError):
        get_db().execute("INSERT INTO appointments (patient_id, doctor_id, date, time, reason)"
                         " SELECT patient_id, doctor_id, date, time, reason FROM appointments WHERE id = 2")


# --- Requests and responses

def test_forms_without_a_csrf_token_are_refused(app):
    client, _ = login(app, "pat2")
    response = client.post("/patient/appointments/2/cancel", base_url=BASE)
    assert response.status_code == 400
    assert query(app, "SELECT status FROM appointments WHERE id = 2")[0][0] == "booked"


def test_security_headers(app):
    for path in ("/login", "/missing"):
        headers = get(app.test_client(), path).headers
        assert "default-src 'none'" in headers["Content-Security-Policy"]
        assert "unsafe-inline" not in headers["Content-Security-Policy"]
        assert headers["X-Frame-Options"] == "DENY"
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["Cache-Control"] == "no-store"


def test_unknown_host_header_is_refused(app):
    assert app.test_client().get("/login", base_url="https://other.example").status_code == 400


def test_doctor_writes_a_report_and_the_patient_reads_it(app):
    doctor, _ = login(app, "doc1")
    response = post(doctor, "/doctor/appointments/2/report", title="Fever", diagnosis="Viral infection",
                    treatment="Fluids and rest")
    assert response.status_code == 302
    report_id = response.location.rsplit("/", 1)[1]
    assert b"Viral infection" in get(login(app, "pat2")[0], f"/patient/reports/{report_id}").data
    assert query(app, "SELECT status FROM appointments WHERE id = 2")[0][0] == "completed"
