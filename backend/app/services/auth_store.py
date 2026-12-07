"""SQLite user store, PBKDF2 password hashing, and HS256 JWT helpers."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time


def _db_path() -> str:
    return os.getenv("META_DB_PATH", "logsentinel_meta.db")


def _jwt_secret() -> bytes:
    return os.getenv("LOGSENTINEL_JWT_SECRET", "logsentinel-dev-secret-change-me").encode("utf-8")


def _jwt_ttl() -> int:
    return int(os.getenv("LOGSENTINEL_JWT_TTL", "43200"))


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def hash_password(password: str, salt: str | None = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 100_000)
    return f"{salt_val}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    if "$" not in stored:
        return False
    salt_val, _ = stored.split("$", 1)
    expected = hash_password(password, salt=salt_val)
    return hmac.compare_digest(expected, stored)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def create_access_token(username: str, role: str) -> str:
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload_dict = {
        "sub": username,
        "role": role,
        "exp": int(time.time()) + _jwt_ttl(),
    }
    payload = _b64url_encode(json.dumps(payload_dict, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = _b64url_encode(hmac.new(_jwt_secret(), signing_input, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def decode_access_token(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header, payload, sig = parts
    signing_input = f"{header}.{payload}".encode("ascii")
    expected_sig = _b64url_encode(hmac.new(_jwt_secret(), signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        data = json.loads(_b64url_decode(payload).decode("utf-8"))
    except Exception:
        return None
    if int(data.get("exp", 0)) < int(time.time()):
        return None
    return {"username": data.get("sub"), "role": data.get("role")}


def seed_default_users() -> None:
    with _connect() as conn:
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count > 0:
            return
        now = datetime.now(timezone.utc).isoformat()
        admin_pw = os.getenv("LOGSENTINEL_ADMIN_PASSWORD", "admin123")
        analyst_pw = os.getenv("LOGSENTINEL_ANALYST_PASSWORD", "analyst123")
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            ("admin", hash_password(admin_pw), "admin", now),
        )
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            ("analyst", hash_password(analyst_pw), "analyst", now),
        )
        conn.commit()


def authenticate_user(username: str, password: str) -> dict | None:
    with _connect() as conn:
        row = conn.execute(
            "SELECT username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    if not row or not verify_password(password, row["password_hash"]):
        return None
    return {"username": row["username"], "role": row["role"]}
