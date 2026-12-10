import sqlite3
from datetime import date

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .db import get_db, like_pattern
from .security import audit, role_required
from .validation import text_field

bp = Blueprint("doctor", __name__, url_prefix="/doctor")


@bp.get("/")
@role_required("doctor")
def home():
    search = request.args.get("q", "").strip()[:80]
    # A doctor only ever searches their own appointments.
    appointments = get_db().execute(
        "SELECT a.*, p.full_name AS patient, r.id AS report_id"
        " FROM appointments a JOIN users p ON p.id = a.patient_id"
        " LEFT JOIN reports r ON r.appointment_id = a.id"
        " WHERE a.doctor_id = ? AND p.full_name LIKE ? ESCAPE '\\'"
        " ORDER BY a.date DESC, a.time DESC",
        (g.user["id"], like_pattern(search)),
    ).fetchall()
    return render_template("doctor_home.html", appointments=appointments, search=search,
                           today=date.today().isoformat())


@bp.route("/appointments/<int:appointment_id>/report", methods=["GET", "POST"])
@role_required("doctor")
def write_report(appointment_id):
    db = get_db()
    appointment = db.execute(
        "SELECT a.*, p.full_name AS patient FROM appointments a"
        " JOIN users p ON p.id = a.patient_id"
        " WHERE a.id = ? AND a.doctor_id = ? AND a.status = 'booked' AND a.date <= ?",
        (appointment_id, g.user["id"], date.today().isoformat()),
    ).fetchone()
    if appointment is None:
        audit("access_denied", f"write report for appointment {appointment_id}")
        abort(404)
    errors = []
    if request.method == "POST":
        title = text_field(request.form, "title", "Title", errors, 3, 100)
        diagnosis = text_field(request.form, "diagnosis", "Diagnosis", errors, 3, 2000)
        treatment = text_field(request.form, "treatment", "Treatment plan", errors, 3, 2000)
        if not errors:
            try:
                report_id = db.execute(
                    "INSERT INTO reports"
                    " (appointment_id, patient_id, doctor_id, title, diagnosis, treatment)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (appointment_id, appointment["patient_id"], g.user["id"],
                     title, diagnosis, treatment),
                ).lastrowid
                db.execute("UPDATE appointments SET status = 'completed' WHERE id = ?",
                           (appointment_id,))
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                errors.append("This appointment already has a report.")
            else:
                audit("report_created", f"report {report_id}")
                flash("Report saved. The patient can read it now.", "success")
                return redirect(url_for("doctor.report", report_id=report_id))
    return render_template("write_report.html", appointment=appointment,
                           errors=errors), 400 if errors else 200


@bp.get("/reports/<int:report_id>")
@role_required("doctor")
def report(report_id):
    row = get_db().execute(
        "SELECT r.*, d.full_name AS doctor, d.specialty, p.full_name AS patient, a.date, a.time"
        " FROM reports r JOIN users d ON d.id = r.doctor_id"
        " JOIN users p ON p.id = r.patient_id"
        " JOIN appointments a ON a.id = r.appointment_id"
        " WHERE r.id = ? AND r.doctor_id = ?",
        (report_id, g.user["id"]),
    ).fetchone()
    if row is None:
        audit("access_denied", f"report {report_id}")
        abort(404)
    audit("report_viewed", f"report {report_id}")
    return render_template("report.html", report=row, patient=row["patient"],
                           back=url_for("doctor.home"))
