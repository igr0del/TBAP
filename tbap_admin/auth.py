"""Authentication helpers: password hashing and cookie sessions."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from typing import Any, Optional

from . import database

SECRET_KEY = b"tbap-secret-key"
ITERATIONS = 390000


def hash_password(raw_password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", raw_password.encode("utf-8"), bytes.fromhex(salt), ITERATIONS
    ).hex()
    return f"{salt}${digest}"


def verify_password(raw_password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    check = hashlib.pbkdf2_hmac(
        "sha256", raw_password.encode("utf-8"), bytes.fromhex(salt), ITERATIONS
    ).hex()
    return hmac.compare_digest(digest, check)


@dataclass
class SessionData:
    user_id: int


SESSION_COOKIE = "tbap_session"


def encode_session(data: SessionData) -> str:
    payload = json.dumps({"user_id": data.user_id}, separators=(",", ":")).encode("utf-8")
    encoded = base64.urlsafe_b64encode(payload).decode("ascii")
    signature = hmac.new(SECRET_KEY, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded}.{signature}"


def decode_session(value: str | None) -> Optional[SessionData]:
    if not value or "." not in value:
        return None
    encoded, provided_sig = value.split(".", 1)
    expected_sig = hmac.new(SECRET_KEY, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(encoded.encode("ascii")).decode("utf-8"))
    except json.JSONDecodeError:
        return None
    if "user_id" not in data:
        return None
    return SessionData(user_id=int(data["user_id"]))


def current_user(session_cookie: str | None) -> Optional[dict[str, Any]]:
    session = decode_session(session_cookie)
    if not session:
        return None
    return database.fetch_user_by_id(session.user_id)

