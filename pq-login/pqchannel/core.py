"""Primitives shared by the server (app/) and the client (pqchannel/client.py).

Handshake, one per request:
  1. server makes a fresh ML-KEM-768 key pair and sends the public key
  2. client encapsulates to it: gets (ciphertext, shared secret)
  3. both sides derive two AES-256-GCM keys from the shared secret with HKDF-SHA256, using the
     public key and ciphertext as salt (so the keys are bound to this exact exchange)
  4. the client seals its request with the client-to-server key; the server seals its reply with
     the server-to-client key

Every sealed message carries additional authenticated data naming the direction, the endpoint
and the handshake id, so a message cannot be replayed to another endpoint or turned around.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_768 as kem

PROTOCOL = b"pq-login/v2"
KEM_NAME = "ML-KEM-768"
AEAD_NAME = "AES-256-GCM"
KDF_NAME = "HKDF-SHA256"

PUBLIC_KEY_BYTES = kem.PUBLIC_KEY_SIZE      # 1184
CIPHERTEXT_BYTES = kem.CIPHERTEXT_SIZE      # 1088
SHARED_SECRET_BYTES = kem.SHARED_SECRET_SIZE  # 32
NONCE_BYTES = 12
MAX_SEALED_BYTES = 4096

keygen, encaps, decaps = kem.keygen, kem.encaps, kem.decaps


class ChannelError(Exception):
    """Anything wrong with an envelope: bad encoding, wrong size, failed authentication."""


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str, *, exact: int | None = None, maximum: int | None = None) -> bytes:
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError, TypeError) as exc:
        raise ChannelError("bad base64") from exc
    if exact is not None and len(data) != exact:
        raise ChannelError("wrong length")
    if maximum is not None and len(data) > maximum:
        raise ChannelError("too long")
    return data


def _frame(parts: list[bytes]) -> bytes:
    out = bytearray()
    for part in parts:
        if len(part) > 0xFFFF:
            raise ValueError("part too long")
        out += len(part).to_bytes(2, "big") + part
    return bytes(out)


def derive_keys(shared_secret: bytes, public_key: bytes, ciphertext: bytes) -> tuple[bytes, bytes]:
    """Returns (client_to_server_key, server_to_client_key)."""
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=64,
        salt=hashlib.sha256(public_key + ciphertext).digest(),
        info=PROTOCOL + b"|keys",
    ).derive(shared_secret)
    return okm[:32], okm[32:]


def associated_data(direction: bytes, endpoint: bytes, handshake_id: bytes) -> bytes:
    return _frame([PROTOCOL, direction, endpoint, handshake_id])


def seal(key: bytes, aad: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    nonce = os.urandom(NONCE_BYTES)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def open_sealed(key: bytes, aad: bytes, nonce: bytes, data: bytes) -> bytes:
    if len(nonce) != NONCE_BYTES:
        raise ChannelError("bad nonce")
    try:
        return AESGCM(key).decrypt(nonce, data, aad)
    except InvalidTag as exc:
        raise ChannelError("authentication failed") from exc