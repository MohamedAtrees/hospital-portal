"""Fill an empty database with demo data.

Passwords are random and saved in instance/demo_accounts.txt, which Git ignores,
so no working password is ever published with the source code.
"""
import secrets
import string
from datetime import date, timedelta
from pathlib import Path

from werkzeug.security import generate_password_hash

from app import create_app
from app.db import get_db

PEOPLE = [
    ("admin", "Salma Fouad", "admin", None),
    ("dr.hany", "Dr. Hany Mansour", "doctor", "Cardiology"),
    ("dr.mona", "Dr. Mona Adel", "doctor", "Paediatrics"),
    ("dr.karim", "Dr. Karim Nabil", "doctor", "Orthopaedics"),
    ("youssef", "Youssef Samir", "patient", None),
    ("nour", "Nour Hassan", "patient", None),
    ("laila", "Laila Ibrahim", "patient", None),
]

# patient, doctor, days from today, time, reason, report (title, diagnosis, treatment)
VISITS = [
    ("youssef", "dr.hany", -21, "10:00", "Chest tightness after exercise",
     ("Cardiac check-up", "Normal ECG. Mildly raised blood pressure, 138/88.",
      "Reduce salt, walk 30 minutes a day.\nMeasure blood pressure weekly and return in 3 months.")),
    ("nour", "dr.hany", -14, "11:30", "Yearly heart check",
     ("Annual cardiology review", "No abnormal findings.", "No treatment needed. Return in 12 months.")),
    ("laila", "dr.karim", -7, "09:30", "Knee pain when climbing stairs",
     ("Knee assessment", "Strained ligament in the right knee. No fracture.",
      "Rest for two weeks, cold compress twice a day, then physiotherapy.")),
    ("youssef", "dr.karim", 0, "09:00", "Lower back pain", None),
    ("nour", "dr.mona", 0, "09:30", "Vaccination advice for my son", None),
    ("laila", "dr.hany", 5, "12:00", "Follow-up on blood test", None),
]


def random_password():
    groups = (string.ascii_lowercase, string.ascii_uppercase, string.digits, "!#%+=?")
    characters = [secrets.choice(group) for group in groups]
    characters += [secrets.choice("".join(groups)) for _ in range(10)]
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)


def main():
    app = create_app()
    with app.app_context():
        db = get_db()
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            raise SystemExit("The database already has accounts. Delete instance/hospital.db "
                             "first if you want fresh demo data.")
        ids, lines = {}, []
        for username, full_name, role, specialty in PEOPLE:
            password = random_password()
            ids[username] = db.execute(
                "INSERT INTO users (username, full_name, email, role, specialty, password_hash)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (username, full_name, f"{username}@noorvalley.example", role, specialty,
                 generate_password_hash(password)),
            ).lastrowid
            lines.append(f"{role:<8} {username:<10} {password}")
        for patient, doctor, offset, time, reason, report in VISITS:
            visit_id = db.execute(
                "INSERT INTO appointments (patient_id, doctor_id, date, time, reason, status)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (ids[patient], ids[doctor], (date.today() + timedelta(days=offset)).isoformat(),
                 time, reason, "completed" if report else "booked"),
            ).lastrowid
            if report:
                db.execute(
                    "INSERT INTO reports"
                    " (appointment_id, patient_id, doctor_id, title, diagnosis, treatment)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (visit_id, ids[patient], ids[doctor], *report),
                )
        accounts = Path(app.instance_path) / "demo_accounts.txt"
        accounts.write_text("\n".join(lines) + "\n", encoding="utf-8")
        db.commit()
    print("Demo data ready. Accounts are in instance/demo_accounts.txt")


if __name__ == "__main__":
    main()
