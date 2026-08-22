import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash


USERS_FILE = Path(__file__).with_name("users.json")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+?[0-9]{10,15}$")


def ensure_user_store():
    if not USERS_FILE.exists():
        USERS_FILE.write_text("[]", encoding="utf-8")


def load_users():
    ensure_user_store()
    return json.loads(USERS_FILE.read_text(encoding="utf-8"))


def save_users(users):
    USERS_FILE.write_text(
        json.dumps(users, indent=2),
        encoding="utf-8",
    )


def normalize_identifier_type(identifier_type):
    normalized = (identifier_type or "").strip().lower()
    if normalized in {"email", "phone"}:
        return normalized
    raise ValueError("Please choose either Email or Phone number.")


def normalize_identifier(identifier_type, identifier_value):
    value = (identifier_value or "").strip()

    if identifier_type == "email":
        normalized = value.lower()
        if not EMAIL_RE.match(normalized):
            raise ValueError("Please enter a valid email address.")
        return normalized

    digits = re.sub(r"\D", "", value)
    if not PHONE_RE.match(digits):
        raise ValueError("Please enter a valid phone number with 10 to 15 digits.")
    return digits


def hash_identifier(identifier_type, identifier_value, pepper):
    normalized = normalize_identifier(identifier_type, identifier_value)
    return hmac.new(
        pepper.encode("utf-8"),
        normalized.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def hash_text(text, pepper):
    value = (text or "").strip().lower()
    return hmac.new(
        pepper.encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def create_user(display_name, identifier_type, identifier_value, password, pepper):
    users = load_users()
    identifier_hash = hash_identifier(identifier_type, identifier_value, pepper)

    if any(user.get("identifier_hash") == identifier_hash for user in users):
        raise ValueError("An account with this email or phone number already exists.")

    user_record = {
        "display_name": display_name.strip(),
        "identifier_type": identifier_type,
        "identifier_hash": identifier_hash,
        "password_hash": generate_password_hash(password),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    users.append(user_record)
    save_users(users)
    return user_record


def find_or_create_google_user(display_name, email, google_sub, pepper):
    users = load_users()
    email_hash = hash_identifier("email", email, pepper)
    google_sub_hash = hash_text(google_sub, pepper)

    for user in users:
        if user.get("provider") == "google" and user.get("google_sub_hash") == google_sub_hash:
            user["display_name"] = display_name.strip() or user["display_name"]
            user["email_hash"] = email_hash
            save_users(users)
            return user

    user_record = {
        "display_name": display_name.strip() or email.split("@", 1)[0],
        "provider": "google",
        "email_hash": email_hash,
        "google_sub_hash": google_sub_hash,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    users.append(user_record)
    save_users(users)
    return user_record


def find_user_by_identifier(identifier_type, identifier_value, pepper):
    users = load_users()
    identifier_hash = hash_identifier(identifier_type, identifier_value, pepper)

    for user in users:
        if user.get("identifier_hash") == identifier_hash:
            return user

    return None


def verify_password(user, password):
    return check_password_hash(user["password_hash"], password)
