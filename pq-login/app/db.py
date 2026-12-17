"""SQLite storage: users (password hashes) and sessions (token hashes)."""
import hashlib
import sqlite3
import time
from contextlib import contextmanager

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at    REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash BLOB PRIMARY KEY,
    username   TEXT NOT NULL,
    expires_at REAL NOT NULL
);
"""


@contextmanager
def connect():
    conn = sqlite3.connect(config.DB_PATH)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init():
    with connect() as c:
        c.executescript(SCHEMA)


def _hash_token(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def create_user(username: str, password_hash: str) -> bool:
    with connect() as c:
        try:
            c.execute("INSERT INTO users VALUES (?, ?, ?)", (username, password_hash, time.time()))
        except sqlite3.IntegrityError:
            return False
    return True


def get_password_hash(username: str):
    with connect() as c:
        row = c.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()
    return row[0] if row else None


def create_session(token: str, username: str, ttl: float):
    with connect() as c:
        c.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
        c.execute("INSERT INTO sessions VALUES (?, ?, ?)", (_hash_token(token), username, time.time() + ttl))


def session_user(token: str):
    with connect() as c:
        row = c.execute("SELECT username, expires_at FROM sessions WHERE token_hash = ?", (_hash_token(token),)).fetchone()
    if row and row[1] > time.time():
        return row[0]
    return None


def delete_session(token: str):
    with connect() as c:
        c.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash_token(token),))