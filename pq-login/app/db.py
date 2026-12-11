"""SQLite storage for users, one-time challenges and sessions.

Challenges and sessions are stored as SHA-256 hashes where they act as
bearer secrets (session tokens), so a database leak does not hand out livw
sessions. Challenges are consumed atomically with DELETE ... RETURNING so a 
nonce can be used at most once even under concurrent requests.
"""
import hashlib
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager

from . import config

_lock = threading.Lock()

SCHEMA =  """
CREATE TABLE IF NOT EXISTS users (
    username    TEXT PRIMARY KEY,
    public_key  BLOB NOT NULL,
    created_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS challenges (
    challenge   BLOB PRIMARY KEY,
    username    TEXT NOT NULL,
    expires_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash  BLOB PRIMARY KEY,
    username    TEXT NOT NULL,
    expires_at  REAL NOT NULL
)
"""

@contextmanager
def connect():
    conn = sqlite3.connect(config.DB_PATH, isolation_level=None, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

def init() -> float:
    with connect() as c:
        c.executescript(SCHEMA)

def _now() -> float:
    return time.time()

# --- users ---------------------------------------------------------------------

def create_user(username: str, public_key: bytes) -> bool:
    """Return false if the username already exsits."""
    with _lock, connect() as c:
        try: 
            c.execute(
                "INSERT INTO users (username, public_key, created_at) VALUES (?, ?, ?)",
                (username, public_key, _now()),
            )
            return True
        except sqlite3.IntegrityError:
            return False

def get_public_key(username: str) -> bytes | None:
    with connect() as c:
        row = c.execute(
            "SELECT public_key FROM users WHERE username = ?", (username,)
        ).fetchone()
        return bytes(row["public_key"]) if row else None

# --- challenges -------------------------------------------------------------------


def issue_challenge(username: str) -> bytes:
    challenge = secrets.token_bytes(config.CHALLENGE_BYTES)
    with connect() as c:
        c.execute("DELETE FROM challenges WHERE expires_at < ?", (_now(),))
        c.execute(
            "INSERT INTO challenges (challenge, username, expires_at) VALUES (?, ?, ?)",
            (challenge, username, _now() + config.CHALLENGE_TTL_SECONDS),
        )
    return challenge


def consume_challenge(challenge: bytes, username: str) -> bool:
    """Atomically delete the challenge. True only if it existed, belonged to
    this user and had not exprired. A second call with the same value is False."""
    with connect() as c: 
        row = c.execute(
            "DELETE FROM challenges WHERE challenge = ? AND username = ? "
            "RETURNING  expires_at",
            (challenge, username)
        ).fetchone()
    return row is not None and row["expires_at"] >= _now()


# --- sessions ------------------------------------------------------------------------

def _hash(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()

def create_session(username: str) -> str:
    token = secrets.token_urlsafe(32)
    with connect() as c: 
        c.execute("DELETE FROM sessions WHERE expires_at < ?", (_now(),))
        c.execute(
            "INSERT INTO sessions (token_hash, username, expires_at) VALUES (?, ?, ?)",
            (_hash(token), username, _now() + config.SESSION_TTL_SECONDS),
            )

    return token


def get_session_user(token: str) -> str | None:
    with connect() as c:
        row = c. execute(
            "SELECT username, expires_at FROM sessions WHERE token_hash = ?",
            (_hash(token),),
        ).fetchone()
    if row and row["expires_at"] >= _now():
        return row["username"]
    return None

def delete_session(token: str) -> None:
    with connect() as c:
        c.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash(token),))