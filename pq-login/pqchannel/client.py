"""Python client for the encrypted login channel.

`http` is any httpx.Client (or FastAPI's TestClient, which is one). Every call runs a fresh
ML-KEM handshake. `wire` records the exact bytes that crossed the connection, so tests and the
demo can show what an eavesdropper would see.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from . import core


class ClientError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


@dataclass
class WireRecord:
    method: str
    path: str
    request: bytes
    response: bytes
    status: int


class PQClient:
    def __init__(self, http):
        self.http = http
        self.wire: list[WireRecord] = []
        self._checked = False

    def _send(self, method, path, **kwargs):
        resp = self.http.request(method, path, **kwargs)
        self.wire.append(WireRecord(method, path, resp.request.content, resp.content, resp.status_code))
        return resp

    def _check_params(self):
        if self._checked:
            return
        p = self._send("GET", "/params").json()
        expected = {"protocol": core.PROTOCOL.decode(), "kem": core.KEM_NAME, "aead": core.AEAD_NAME,
                    "kdf": core.KDF_NAME, "public_key_bytes": core.PUBLIC_KEY_BYTES,
                    "ciphertext_bytes": core.CIPHERTEXT_BYTES}
        for key, value in expected.items():
            if p.get(key) != value:
                raise ClientError(f"server parameter {key!r} is {p.get(key)!r}, expected {value!r}")
        self._checked = True

    def _call(self, endpoint: str, payload: dict) -> tuple[int, dict]:
        self._check_params()
        resp = self._send("POST", "/channel/init")
        if resp.status_code != 200:
            raise ClientError("could not start a handshake", resp.status_code)
        init = resp.json()
        try:
            hid = init["handshake_id"]
            public_key = core.b64d(init["public_key"], exact=core.PUBLIC_KEY_BYTES)
        except (KeyError, core.ChannelError) as exc:
            raise ClientError("malformed handshake from server") from exc

        ciphertext, shared = core.encaps(public_key)
        k_c2s, k_s2c = core.derive_keys(shared, public_key, ciphertext)
        nonce, data = core.seal(
            k_c2s,
            core.associated_data(b"req", endpoint.encode(), hid.encode()),
            json.dumps(payload).encode(),
        )
        resp = self._send(
            "POST", f"/{endpoint}",
            json={"handshake_id": hid, "ciphertext": core.b64e(ciphertext),
                  "nonce": core.b64e(nonce), "data": core.b64e(data)},
        )
        if resp.status_code >= 400:
            detail = resp.json().get("detail") if resp.headers.get("content-type", "").startswith("application/json") else None
            raise ClientError(detail or f"request failed ({resp.status_code})", resp.status_code)
        try:
            body = resp.json()
            plain = core.open_sealed(
                k_s2c,
                core.associated_data(b"resp", endpoint.encode(), hid.encode()),
                core.b64d(body["nonce"], exact=core.NONCE_BYTES),
                core.b64d(body["data"], maximum=core.MAX_SEALED_BYTES),
            )
            return resp.status_code, json.loads(plain)
        except (KeyError, ValueError, core.ChannelError) as exc:
            raise ClientError("the server's reply failed authentication") from exc

    def register(self, username: str, password: str) -> None:
        self._call("register", {"username": username, "password": password})

    def login(self, username: str, password: str) -> str:
        _, body = self._call("login", {"username": username, "password": password})
        return body["token"]

    def _bearer(self, method, path, token):
        return self._send(method, path, headers={"Authorization": f"Bearer {token}"})

    def me(self, token: str) -> dict:
        resp = self._bearer("GET", "/me", token)
        if resp.status_code != 200:
            raise ClientError("not signed in", resp.status_code)
        return resp.json()

    def logout(self, token: str) -> None:
        self._bearer("POST", "/logout", token)