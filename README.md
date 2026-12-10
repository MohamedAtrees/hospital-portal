# Noor Valley Hospital portal

A patient appointments portal for a fictional hospital, built with Python, Flask and SQLite for the
Cybersecurity Basics project (Option 2). Security controls are part of the design, and an automated
test covers most of them.

## Run it

In PowerShell, inside this folder:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python seed.py
.venv\Scripts\python run.py
```

Open https://localhost:5443. The browser warns about the certificate because it is self-signed for
localhost. `seed.py` writes random demo passwords to `instance/demo_accounts.txt`.

- Plain HTTP for a quick local check: `python run.py --http`, then http://localhost:5000
- Run the tests: `python -m pytest`
- Start again with fresh data: stop the portal, delete `instance/hospital.db`, run `seed.py`

The `instance` folder holds the database, the signing key, the TLS key and the demo passwords.
Git ignores it. Never upload it.

## Roles

| Role | Can do | Cannot do |
|---|---|---|
| Patient | Register, book and cancel own visits, read own reports | See other patients, choose a role |
| Doctor | See own schedule, search own patients, write and read own reports | See other doctors' patients or reports |
| Admin | Add doctors, disable and unlock accounts, read the audit log | Open any medical report |

## Assets, risks and protections

| Asset | Page or feature | Who can access it | Criticality | Risk | Protection | Code |
|---|---|---|---|---|---|---|
| Medical reports | `/patient/reports/<id>`, `/doctor/reports/<id>` | The patient and the doctor who wrote it | Critical | Changing the ID in the URL to read another report | Ownership is part of the SQL query, other IDs return 404 and are logged | `patient.py`, `doctor.py` |
| Passwords | Register, login, change password | Nobody, only hashes are stored | Critical | Database leak, weak passwords | Salted scrypt hashes, password policy | `security.py`, `auth.py` |
| Database | Every page | The server only | Critical | SQL injection | Every value is passed as a `?` parameter | all modules |
| Admin panel | `/admin/...` | Admin | Critical | A patient or doctor opening admin pages | Role check on the server for every request | `security.py` |
| Secret key, TLS key | Server files | The server only | Critical | Keys published with the source code | Random keys created on first run, kept out of Git | `__init__.py`, `run.py` |
| User accounts | `/login` | Account owner | High | Password guessing | Lock after 5 failures for 15 minutes, limit per address, one message for every failure | `security.py` |
| Sessions and cookies | Every signed-in page | Account owner | High | Cookie theft, requests sent from another site | HttpOnly, Secure and SameSite cookie, CSRF token, 30 minute limit, server-side revocation | `__init__.py`, `security.py` |
| Data in transit | Every page | Both ends of the connection | High | Sniffing | HTTPS with a TLS certificate | `run.py` |
| Appointments | `/patient/book`, `/doctor/` | The patient and their doctor | Medium | Scripts typed into a form, false dates, double booking | Output escaping, strict Content Security Policy, server-side validation, unique index | `templates`, `patient.py`, `schema.sql` |
| Audit log | `/admin/audit` | Admin | Medium | No trace after an incident | Logins, failures, denied access and account changes are recorded | `security.py` |
| Server | Network port | This computer only | Medium | Access from the network | Listens on 127.0.0.1 only, accepts only known host names | `run.py`, `__init__.py` |

## Known limits

- Flask's built-in server is for the lab. A real deployment needs a production server, a certificate
  from a trusted authority, and `ENABLE_HSTS` turned on.
- There is no second login factor (MFA) and no email confirmation.
- The registration form says when a username or email is taken.
- Someone who knows a username can lock that account for 15 minutes. The admin can unlock it.
- The SQLite file is not encrypted on disk, and an admin with file access could edit the audit log.

Run security tools only against your own copy, on your own computer or lab machines.
