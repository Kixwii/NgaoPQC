"""Thin wrapper around the ML-DSA library so the rest of the app never
touches it directly. All cryptography lives in the vetted library; this module
only fixes the parameter set, the context string and the message format.

Design rationale and sources: docs/DESIGN.md
  - Parameter set (ML-DSA-65) and the context string: [FIPS204]
  - Why lattices / what LWE is: [W-LWE], [R09], [LPR13]
"""
from pqcrypto import InvalidSignatureError
from pqcrypto.sign.ml_dsa_65 import (
    PUBLIC_KEY_SIZE,
    SIGNATURE_SIZE,
    verify as _verify,
)

from . import config

__all__ = [
    "PUBLIC_KEY_SIZE",
    "SIGNATURE_SIZE",
    "build_message",
    "build_register_message",
    "verify_signature",
]


def _frame(parts: list[bytes]) -> bytes:
    """Concatenate parts, each prefixed by its 2-byte big-endian length.

    Length prefixes make the encoding unambiguous: two different lists of parts
    can never produce the same bytes. The browser client implements the same
    framing (client/public/src/protocol.js) and tests/test_interop.py checks the
    two produce identical bytes.
    """
    for p in parts:
        if len(p) > 0xFFFF:
            raise ValueError("part too long to frame")
    return b"".join(len(p).to_bytes(2, "big") + p for p in parts)


def build_message(challenge: bytes, username: str) -> bytes:
    """The exact bytes the client must sign to log in.

    Binding the RP id and username into the message means a signature is only
    valid for this service and this account.
    """
    return _frame([b"pq-login-challenge", config.RP_ID.encode(), username.encode(), challenge])


def build_register_message(username: str, public_key: bytes) -> bytes:
    """The exact bytes the client must sign to register (proof of possession).

    The label differs from the login label, so a signature made for one purpose
    can never be accepted for the other. Including the public key binds the
    proof to the key being registered.
    """
    return _frame([b"pq-login-register", config.RP_ID.encode(), username.encode(), public_key])


def verify_signature(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return True only if the signature is valid. Never raises on bad input."""
    if len(public_key) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE:
        return False
    try:
        _verify(public_key, message, signature, context=config.SIGNING_CONTEXT)
    except InvalidSignatureError:
        return False
    except Exception:
        return False
    return True