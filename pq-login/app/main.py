"""Passwordless login with ML-DSA (FIPS 204) challenge-response.

Flow
  0. client signs build_register_message(username, public_key) with its new key
  1. POST /register           {username, public_key, signature} -> stores public key
                              (the signature proves the client holds the private key)
  2. POST /login/challenge    {username}                        -> {challenge}
  3. client signs build_message(challenge, username) with ML-DSA
  4. POST /login/verify       {username, challenge, signature}  -> {token}
  5. GET  /me                 Authorization: Bearer <token>

The browser client in client/public/ is served at "/" (same origin, so no CORS).
"""
import base64
import binascii
import re
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import config, crypto, db

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init()
    yield


app = FastAPI(title="PQ Login", lifespan=lifespan)

# The browser keeps the user's (encrypted) private key, so any script running on
# this origin is a threat. Allow only our own files: no inline script or style,
# no third-party hosts, no framing. /docs is excluded because Swagger UI needs
# a CDN and inline script.
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
CSP_EXEMPT_PREFIXES = ("/docs", "/redoc", "/openapi.json")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if not request.url.path.startswith(CSP_EXEMPT_PREFIXES):
        response.headers.setdefault("Content-Security-Policy", CSP)
    if response.headers.get("content-type", "").startswith("application/json"):
        response.headers.setdefault("Cache-Control", "no-store")  # challenges and tokens
    return response


# --- helpers -----------------------------------------------------------------

def b64decode(value: str, field: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(400, f"{field} is not valid base64")


def b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode()


def check_username(username: str) -> str:
    # fullmatch, not match: "$" would also accept a trailing newline, letting
    # "alice\n" become a second account that looks identical to "alice".
    if not USERNAME_RE.fullmatch(username):
        raise HTTPException(400, "username must be 3-32 chars: letters, digits, _ . -")
    return username


def current_user(authorization: str | None = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing bearer token")
    user = db.get_session_user(authorization.removeprefix("Bearer ").strip())
    if user is None:
        raise HTTPException(401, "invalid or expired session")
    return user


# --- schemas -----------------------------------------------------------------

class RegisterIn(BaseModel):
    username: str
    public_key: str = Field(description="base64 ML-DSA-65 public key")
    signature: str = Field(
        description="base64 ML-DSA-65 signature over the registration message "
        "(proof that the client holds the private key)"
    )


class ChallengeIn(BaseModel):
    username: str


class VerifyIn(BaseModel):
    username: str
    challenge: str = Field(description="base64 challenge returned by /login/challenge")
    signature: str = Field(description="base64 ML-DSA-65 signature")


# --- routes ------------------------------------------------------------------

@app.get("/params")
def params():
    """What a client needs to know to produce a valid signature."""
    return {
        "algorithm": config.ALGORITHM,
        "rp_id": config.RP_ID,
        "context": config.SIGNING_CONTEXT.decode(),
        "public_key_bytes": crypto.PUBLIC_KEY_SIZE,
        "signature_bytes": crypto.SIGNATURE_SIZE,
        "message_format": "for each of [b'pq-login-challenge', rp_id, username, "
                          "challenge]: 2-byte big-endian length + bytes; concatenated",
        "register_message_format": "same framing over [b'pq-login-register', rp_id, "
                                   "username, public_key]",
    }


@app.post("/register", status_code=201)
def register(body: RegisterIn):
    username = check_username(body.username)
    public_key = b64decode(body.public_key, "public_key")
    if len(public_key) != crypto.PUBLIC_KEY_SIZE:
        raise HTTPException(400, f"public_key must be {crypto.PUBLIC_KEY_SIZE} bytes")
    # Proof of possession: only someone holding the private key can sign this, so
    # nobody can register a public key they merely copied from somewhere else.
    signature = b64decode(body.signature, "signature")
    message = crypto.build_register_message(username, public_key)
    if not crypto.verify_signature(public_key, message, signature):
        raise HTTPException(400, "invalid proof of possession")
    if not db.create_user(username, public_key):
        raise HTTPException(409, "username already taken")
    return {"username": username}


@app.post("/login/challenge")
def login_challenge(body: ChallengeIn):
    username = check_username(body.username)
    # Always issue a challenge, even for unknown users, so this endpoint does
    # not reveal which usernames exist. /login/verify fails identically for
    # unknown users and bad signatures.
    challenge = db.issue_challenge(username)
    return {"challenge": b64encode(challenge), "expires_in": config.CHALLENGE_TTL_SECONDS}


@app.post("/login/verify")
def login_verify(body: VerifyIn):
    username = check_username(body.username)
    challenge = b64decode(body.challenge, "challenge")
    signature = b64decode(body.signature, "signature")

    # Consume first: the challenge is burned whether or not the signature is
    # good, so an attacker gets exactly one guess per challenge.
    fresh = db.consume_challenge(challenge, username)
    public_key = db.get_public_key(username)
    message = crypto.build_message(challenge, username)

    # Verify even when earlier checks failed (against a dummy key) so timing
    # does not separate the failure reasons.
    ok = crypto.verify_signature(public_key or bytes(crypto.PUBLIC_KEY_SIZE), message, signature)
    if not (fresh and public_key and ok):
        raise HTTPException(401, "authentication failed")

    return {"token": db.create_session(username), "expires_in": config.SESSION_TTL_SECONDS}


@app.post("/logout", status_code=204)
def logout(authorization: str | None = Header(default=None)):
    current_user(authorization)
    db.delete_session(authorization.removeprefix("Bearer ").strip())


@app.get("/me")
def me(user: str = Depends(current_user)):
    return {"username": user}


# Must come last: a mount at "/" matches everything the API routes above did not.
if config.CLIENT_DIR.is_dir():
    app.mount("/", StaticFiles(directory=config.CLIENT_DIR, html=True), name="client")