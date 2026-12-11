"""Thin wrapper around the ML-DSA library so the rest of the app never
touches it directly. All cyptography lives in the vetted library. This module
only fixes the parameter set, the conteext string and the message format.

Design rationale and sources: docs/DESIGN.md
    - Parameter set (ML-DSA-65) and the context string: [FIPS204]
    - WHY lattices / what LWE is: [W-LWE], [R09], [LPR13]
"""
from pqcrypto import InvalidSignatureError
from pqcrypto.sign.ml_dsa_65 import (
    PUBLIC_KEY_SIZE,
    SIGNATURE_SIZE,
    verify as _verify,
)

from . import config

__all__ = ["PUBLIC_KEY_SIZE", "SIGNATURE_SIZE", "build_message", "verify_signature"]

def build_message(challenge: bytes, username: str) -> bytes: 
    """The exact bytes the client must sign.
    
    Binding the RP id and username into the message means a signture is only
    valid for this service and this account. Lenght prefixes prevent two
    different (rp_id, username, challenges) tuples from encoding identically.    
    """

    parts = [b"pq-login-challenge", config.RP_ID.encode(), username.encode(), challenge]
    return b"".join(len(p).to_bytes(2, "big") + p for p in parts)


def verify_signature(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return True only if the signature is valid. Never raises in bad input."""
    if len(public_key) != PUBLIC_KEY_SIZE or len(signature) != SIGNATURE_SIZE:
        return False
    try:
        _verify(public_key, message, signature, context=config.SIGNING_CONTEXT)
    except InvalidSignatureError:
        return False
    except Exception:
        return False
    return True