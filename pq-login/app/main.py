"""Encrypted-login server.

Credentials never travel in the clear at the application layer: each register or login request
is sealed with keys from a fresh ML-KEM-768 exchange (see pqchannel/core.py). This sits ON TOP
of TLS, which must still be deployed: the KEM public key the server sends is not authenticated
by this protocol, so TLS is what stops an active attacker substituting their own.
"""
import json
import re
import secrets
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field

from pqchannel import core

from . import config, db, passwords
from .handshakes import HandshakeStore, StoreFull

_USERNAME = re.compile(r"[A-Za-z0-9_.-]{3,32}")

@asynccontextmanager
async def lifespan(_app):
    db.init()
    yield


app = FastAPI(title="PQ Login", docs_url="/docs", lifespan=lifespan)
store = HandshakeStore(config.HANDSHAKE_TTL_SECONDS, config.MAX_PENDING_HANDSHAKES)


@app.middleware("http")
async def no_store(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


class Envelope(BaseModel):
    handshake_id: str = Field(max_length=64)
    ciphertext: str = Field(max_length=2 * core.CIPHERTEXT_BYTES)
    nonce: str = Field(max_length=64)
    data: str = Field(max_length=2 * core.MAX_SEALED_BYTES)


def _open_request(endpoint: str, env: Envelope) -> tuple[dict, bytes, str]:
    """Run the server half of the handshake and decrypt. The handshake is consumed first, whatever happens."""
    taken = store.take(env.handshake_id)
    if taken is None:
        raise HTTPException(400, "unknown, used or expired handshake")
    public_key, secret_key = taken
    try:
        ciphertext = core.b64d(env.ciphertext, exact=core.CIPHERTEXT_BYTES)
        nonce = core.b64d(env.nonce, exact=core.NONCE_BYTES)
        data = core.b64d(env.data, maximum=core.MAX_SEALED_BYTES)
        shared = core.decaps(secret_key, ciphertext)  # a bad ciphertext yields a junk key, not an error
        k_c2s, k_s2c = core.derive_keys(shared, public_key, ciphertext)
        plain = core.open_sealed(
            k_c2s, core.associated_data(b"req", endpoint.encode(), env.handshake_id.encode()), nonce, data
        )
        body = json.loads(plain)
        if not isinstance(body, dict):
            raise ValueError
    except (core.ChannelError, ValueError):
        raise HTTPException(400, "invalid envelope")
    return body, k_s2c, env.handshake_id


def _seal_response(endpoint: str, key: bytes, hid: str, payload: dict) -> dict:
    nonce, data = core.seal(
        key, core.associated_data(b"resp", endpoint.encode(), hid.encode()), json.dumps(payload).encode()
    )
    return {"nonce": core.b64e(nonce), "data": core.b64e(data)}


def _credentials(body: dict) -> tuple[str, str]:
    username, password = body.get("username"), body.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        raise HTTPException(400, "invalid envelope")
    return username, password


@app.get("/params")
def params():
    return {
        "protocol": core.PROTOCOL.decode(),
        "kem": core.KEM_NAME,
        "aead": core.AEAD_NAME,
        "kdf": core.KDF_NAME,
        "public_key_bytes": core.PUBLIC_KEY_BYTES,
        "ciphertext_bytes": core.CIPHERTEXT_BYTES,
        "handshake_ttl_seconds": config.HANDSHAKE_TTL_SECONDS,
    }


@app.post("/channel/init")
def channel_init():
    try:
        hid, public_key = store.create()
    except StoreFull:
        raise HTTPException(503, "too many pending handshakes, try again shortly")
    return {"handshake_id": hid, "public_key": core.b64e(public_key)}


@app.post("/register", status_code=201)
def register(env: Envelope):
    body, key, hid = _open_request("register", env)
    username, password = _credentials(body)
    if not db_username_ok(username):
        raise HTTPException(400, "username must be 3-32 characters: letters, digits, _ . -")
    if len(password) < config.MIN_PASSWORD_LENGTH or len(password.encode()) > config.MAX_PASSWORD_BYTES:
        raise HTTPException(400, f"password must be at least {config.MIN_PASSWORD_LENGTH} characters")
    if not db.create_user(username, passwords.hash_password(password)):
        raise HTTPException(409, "username taken")
    return _seal_response("register", key, hid, {"username": username})


@app.post("/login")
def login(env: Envelope):
    body, key, hid = _open_request("login", env)
    username, password = _credentials(body)
    if len(password.encode()) > config.MAX_PASSWORD_BYTES:
        raise HTTPException(401, "invalid credentials")
    stored = db.get_password_hash(username) if db_username_ok(username) else None
    if not passwords.verify_password(password, stored):
        raise HTTPException(401, "invalid credentials")
    token = secrets.token_urlsafe(32)
    db.create_session(token, username, config.SESSION_TTL_SECONDS)
    # The token travels inside the sealed reply, so it is not visible to a network observer
    # at the application layer. Later requests present it as a bearer token (protect with TLS).
    return _seal_response("login", key, hid, {"token": token, "expires_in": config.SESSION_TTL_SECONDS})


def db_username_ok(username: str) -> bool:
    return _USERNAME.fullmatch(username) is not None


def current_user(authorization: str | None = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "not signed in")
    user = db.session_user(authorization[7:])
    if user is None:
        raise HTTPException(401, "not signed in")
    return user


@app.get("/me")
def me(user: str = Depends(current_user)):
    return {"username": user}


@app.post("/logout", status_code=204)
def logout(authorization: str | None = Header(default=None)):
    if authorization and authorization.startswith("Bearer "):
        db.delete_session(authorization[7:])
    return Response(status_code=204)