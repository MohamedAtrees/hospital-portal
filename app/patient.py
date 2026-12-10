import sqlite3
from datetime import date, datetime, timedelta

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .db import get_db
from .security import audit, role_required
from .validation import text_field

bp = Blueprint("patient", __name__, url_prefix="/patient")

TIME_SLOTS = [f"{hour:02d}:{minute:02d}" for hour in range(9, 17) for minute in (0, 30)]
BOOKING_DAYS = 60


@bp.get("/")
@role_required("patient")
def home():
    appointments = get_db().execute(
        "SELECT a.*, d.full_name AS doctor, d.specialty, r.id AS report_id"
        " FROM appointments a JOIN users d ON d.id = a.doctor_id"
        " LEFT JOIN reports r ON r.appointment_id = a.id"
        " WHERE a.patient_id = ? ORDER BY a.date DESC, a.time DESC",
        (g.user["id"],),
    ).fetchall()
    return render_template("patient_home.html", appointments=appointments)


def check_slot(day, time, errors):
    try:
        chosen = date.fromisoformat(day)
    except ValueError:
        errors.append("Choose a valid date.")
        return
    if time not in TIME_SLOTS:
        errors.append("Choose a time from the list.")
        return
    if not date.today() <= chosen <= date.today() + timedelta(days=BOOKING_DAYS):
        errors.append(f"Choose a date within the next {BOOKING_DAYS} days.")
    elif datetime.fromisoformat(f"{chosen.isoformat()}T{time}") <= datetime.now():
        errors.append("That time has already passed.")


@bp.route("/book", methods=["GET", "POST"])
@role_required("patient")
def book():
    db = get_db()
    doctors = db.execute(
        "SELECT id, full_name, specialty FROM users"
        " WHERE role = 'doctor' AND is_active = 1 ORDER BY full_name"
    ).fetchall()
    errors = []
    if request.method == "POST":
        doctor_id = request.form.get("doctor_id", type=int)
        day, time = request.form.get("date", ""), request.form.get("time", "")
        reason = text_field(request.form, "reason", "Reason for visit", errors, 3, 300)
        if doctor_id not in {doctor["id"] for doctor in doctors}:
            errors.append("Choose a doctor from the list.")
        check_slot(day, time, errors)
        if not errors:
            try:
                # The patient is always the signed-in user, never a form value.
                db.execute(
                    "INSERT INTO appointments (patient_id, doctor_id, date, time, reason)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (g.user["id"], doctor_id, date.fromisoformat(day).isoformat(), time, reason),
                )
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                errors.append("That time is taken. Choose another one.")
            else:
                audit("appointment_booked", f"{day} {time}")
                flash("Appointment booked.", "success")
                return redirect(url_for("patient.home"))
    return render_template(
        "book.html", doctors=doctors, slots=TIME_SLOTS, errors=errors,
        first_day=date.today().isoformat(),
        last_day=(date.today() + timedelta(days=BOOKING_DAYS)).isoformat(),
    ), 400 if errors else 200


@bp.post("/appointments/<int:appointment_id>/cancel")
@role_required("patient")
def cancel(appointment_id):
    db = get_db()
    changed = db.execute(
        "UPDATE appointments SET status = 'cancelled'"
        " WHERE id = ? AND patient_id = ? AND status = 'booked'",
        (appointment_id, g.user["id"]),
    ).rowcount
    db.commit()
    if not changed:
        audit("access_denied", f"cancel appointment {appointment_id}")
        abort(404)
    audit("appointment_cancelled", f"appointment {appointment_id}")
    flash("Appointment cancelled.", "info")
    return redirect(url_for("patient.home"))


@bp.get("/reports/<int:report_id>")
@role_required("patient")
def report(report_id):
    # Ownership is part of the query, so another patient's ID finds nothing.
    row = get_db().execute(
        "SELECT r.*, d.full_name AS doctor, d.specialty, a.date, a.time"
        " FROM reports r JOIN users d ON d.id = r.doctor_id"
        " JOIN appointments a ON a.id = r.appointment_id"
        " WHERE r.id = ? AND r.patient_id = ?",
        (report_id, g.user["id"]),
    ).fetchone()
    if row is None:
        audit("access_denied", f"report {report_id}")
        abort(404)
    audit("report_viewed", f"report {report_id}")
    return render_template("report.html", report=row, patient=g.user["full_name"],
                           back=url_for("patient.home"))
