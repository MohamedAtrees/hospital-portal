"""Input validation shared by the registration and admin forms."""
import re

USERNAME = re.compile(r"[A-Za-z0-9_.]{3,30}")
EMAIL = re.compile(r"[^@\s]{1,64}@[^@\s]{1,185}\.[^@\s.]{2,24}")


def text_field(form, name, label, errors, minimum=1, maximum=100):
    value = form.get(name, "").strip()
    if len(value) < minimum:
        errors.append(f"{label} is required." if minimum == 1
                      else f"{label} needs at least {minimum} characters.")
    elif len(value) > maximum:
        errors.append(f"{label} can be at most {maximum} characters.")
    return value


def account_fields(form, errors):
    full_name = text_field(form, "full_name", "Full name", errors, 3, 80)
    username = form.get("username", "").strip()
    email = form.get("email", "").strip()
    if not USERNAME.fullmatch(username):
        errors.append("Username: 3 to 30 letters, numbers, dots or underscores.")
    if not EMAIL.fullmatch(email):
        errors.append("Enter a valid email address.")
    return full_name, username, email
