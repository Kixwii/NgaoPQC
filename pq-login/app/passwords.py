"""Password hashing with scrypt from the standard library.

Stored as  scrypt$N$r$p$salt$hash  (base64). Verification is constant-time, and a login for a
user that does not exist still performs a full hash so timing does not reveal which usernames exist.
"""
import base64
import hashlib
import hmac
import os

from . import config

_MAXMEM = 128 * 1024 * 1024


def _scrypt(password: bytes, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, dklen=32, maxmem=_MAXMEM)


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    n, r, p = config.SCRYPT_N, config.SCRYPT_R, config.SCRYPT_P
    digest = _scrypt(password.encode(), salt, n, r, p)
    b = lambda x: base64.b64encode(x).decode()
    return f"scrypt${n}${r}${p}${b(salt)}${b(digest)}"


def verify_password(password: str, stored: str | None) -> bool:
    real = stored is not None
    try:
        _, n, r, p, salt, digest = (stored if real else _dummy_hash()).split("$")
        expected = base64.b64decode(digest)
        actual = _scrypt(password.encode(), base64.b64decode(salt), int(n), int(r), int(p))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected) and real


_DUMMY = None


def _dummy_hash() -> str:
    global _DUMMY
    if _DUMMY is None or f"${config.SCRYPT_N}$" not in _DUMMY:
        _DUMMY = hash_password("dummy-password-for-timing")
    return _DUMMY