import json

import pytest

from pqchannel import core
from pqchannel.client import ClientError, PQClient

PW = "correct horse battery staple"


# ---- primitives -----------------------------------------------------------------------------

def test_kem_round_trip_and_sizes():
    pk, sk = core.keygen()
    ct, ss = core.encaps(pk)
    assert core.decaps(sk, ct) == ss
    assert (len(pk), len(ct), len(ss)) == (1184, 1088, 32)


def test_kem_tampered_ciphertext_gives_a_different_secret():
    pk, sk = core.keygen()
    ct, ss = core.encaps(pk)
    bad = bytearray(ct)
    bad[5] ^= 1
    assert core.decaps(sk, bytes(bad)) != ss


def test_derived_keys_differ_by_direction_and_by_exchange():
    pk, sk = core.keygen()
    ct, ss = core.encaps(pk)
    a, b = core.derive_keys(ss, pk, ct)
    assert a != b and len(a) == len(b) == 32
    pk2, _ = core.keygen()
    ct2, ss2 = core.encaps(pk2)
    assert core.derive_keys(ss2, pk2, ct2) != (a, b)
    assert core.derive_keys(ss, pk, ct) == (a, b)


def test_seal_open_round_trip_and_rejects_changes():
    key = b"k" * 32
    aad = core.associated_data(b"req", b"login", b"hid")
    nonce, data = core.seal(key, aad, b"hello")
    assert core.open_sealed(key, aad, nonce, data) == b"hello"
    with pytest.raises(core.ChannelError):
        core.open_sealed(key, core.associated_data(b"req", b"register", b"hid"), nonce, data)
    with pytest.raises(core.ChannelError):
        core.open_sealed(key, core.associated_data(b"resp", b"login", b"hid"), nonce, data)
    with pytest.raises(core.ChannelError):
        core.open_sealed(key, aad, nonce, data[:-1] + bytes([data[-1] ^ 1]))
    with pytest.raises(core.ChannelError):
        core.open_sealed(b"x" * 32, aad, nonce, data)


def test_associated_data_cannot_be_confused_by_shifting_bytes():
    assert core.associated_data(b"req", b"login", b"x") != core.associated_data(b"req", b"logi", b"nx")


def test_strict_base64():
    for bad in ("not base64!", "AAA", "AA==\n"):
        with pytest.raises(core.ChannelError):
            core.b64d(bad, exact=2)


# ---- end to end -----------------------------------------------------------------------------

def test_register_login_me_logout(client):
    client.register("alice", PW)
    token = client.login("alice", PW)
    assert client.me(token) == {"username": "alice"}
    client.logout(token)
    with pytest.raises(ClientError):
        client.me(token)


def test_wrong_password_and_unknown_user_look_identical(client):
    client.register("alice", PW)
    with pytest.raises(ClientError) as wrong:
        client.login("alice", "this is not the password")
    with pytest.raises(ClientError) as unknown:
        client.login("nobody_here", PW)
    assert (wrong.value.status, str(wrong.value)) == (unknown.value.status, str(unknown.value)) == (401, "invalid credentials")


def test_duplicate_username_and_weak_password_and_bad_username(client):
    client.register("alice", PW)
    with pytest.raises(ClientError) as dup:
        client.register("alice", "another long password!")
    assert dup.value.status == 409
    with pytest.raises(ClientError) as weak:
        client.register("bob_ok", "short")
    assert weak.value.status == 400
    for name in ("al", "alice\n", "a b c", "x" * 33, "bob/../"):
        with pytest.raises(ClientError) as bad:
            client.register(name, PW)
        assert bad.value.status == 400


def test_passwords_are_stored_hashed(client, tmp_path):
    from app import config, db

    client.register("alice", PW)
    stored = db.get_password_hash("alice")
    assert stored.startswith("scrypt$") and PW not in stored
    assert PW.encode() not in open(config.DB_PATH, "rb").read()


# ---- what an eavesdropper sees --------------------------------------------------------------

def test_the_wire_never_contains_the_password_username_or_token(client):
    client.register("alice_secret_name", PW)
    token = client.login("alice_secret_name", PW)
    sensitive = [PW.encode(), b"alice_secret_name", token.encode(), b"correct horse"]
    for record in client.wire:
        if record.path in ("/register", "/login"):
            blob = record.request + record.response
            for needle in sensitive:
                assert needle not in blob, (record.path, needle)


def test_requests_for_the_same_login_look_different_every_time(client):
    client.register("alice", PW)
    client.login("alice", PW)
    client.login("alice", PW)
    logins = [r.request for r in client.wire if r.path == "/login"]
    assert len(logins) == 2 and logins[0] != logins[1]


# ---- attacks on the envelope ----------------------------------------------------------------

def _prepare(http, endpoint, payload):
    """Do the client half by hand and return (envelope dict, keys) so tests can mangle it."""
    init = http.post("/channel/init").json()
    hid, pk = init["handshake_id"], core.b64d(init["public_key"], exact=1184)
    ct, ss = core.encaps(pk)
    k_c2s, k_s2c = core.derive_keys(ss, pk, ct)
    nonce, data = core.seal(k_c2s, core.associated_data(b"req", endpoint.encode(), hid.encode()), json.dumps(payload).encode())
    env = {"handshake_id": hid, "ciphertext": core.b64e(ct), "nonce": core.b64e(nonce), "data": core.b64e(data)}
    return env, k_s2c


def test_replaying_a_captured_login_is_rejected(http, client):
    client.register("alice", PW)
    env, _ = _prepare(http, "login", {"username": "alice", "password": PW})
    assert http.post("/login", json=env).status_code == 200
    assert http.post("/login", json=env).status_code == 400


def test_a_login_envelope_cannot_be_used_as_a_registration(http):
    env, _ = _prepare(http, "login", {"username": "mallory", "password": PW})
    assert http.post("/register", json=env).status_code == 400
    # and the handshake was burned by the attempt
    assert http.post("/login", json=env).status_code == 400


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "data"])
def test_tampering_with_any_field_fails_and_burns_the_handshake(http, client, field):
    client.register("alice", PW)
    env, _ = _prepare(http, "login", {"username": "alice", "password": PW})
    raw = bytearray(core.b64d(env[field]))
    raw[0] ^= 1
    mangled = {**env, field: core.b64e(bytes(raw))}
    assert http.post("/login", json=mangled).status_code == 400
    assert http.post("/login", json=env).status_code == 400  # original now unusable too


def test_unknown_handshake_and_malformed_bodies(http):
    env, _ = _prepare(http, "login", {"username": "a", "password": "b"})
    assert http.post("/login", json={**env, "handshake_id": "nope"}).status_code == 400
    assert http.post("/login", json={"handshake_id": "x"}).status_code == 422
    assert http.post("/login", json={**env, "data": "!!!"}).status_code in (400, 422)
    assert http.post("/login", json={**env, "data": "A" * 20000}).status_code == 422


def test_expired_handshake_is_rejected(http, monkeypatch):
    from app import main

    now = [1000.0]
    monkeypatch.setattr(main.store, "clock", lambda: now[0])
    env, _ = _prepare(http, "login", {"username": "alice", "password": PW})
    now[0] += 61
    assert http.post("/login", json=env).status_code == 400


def test_payload_with_wrong_shape_is_rejected(http, client):
    for payload in ({"username": 5, "password": "x"}, {"username": "alice"}, ["not", "a", "dict"]):
        env, _ = _prepare(http, "login", payload)
        assert http.post("/login", json=env).status_code == 400


def test_server_reply_cannot_be_forged(http, client):
    """A client must refuse a reply that was not sealed with the real handshake keys."""
    client.register("alice", PW)

    real_request = http.request

    def tampered(method, url, **kw):
        resp = real_request(method, url, **kw)
        if url == "/login":
            body = resp.json()
            data = bytearray(core.b64d(body["data"]))
            data[0] ^= 1
            resp._content = json.dumps({"nonce": body["nonce"], "data": core.b64e(bytes(data))}).encode()
        return resp

    http.request = tampered
    with pytest.raises(ClientError, match="failed authentication"):
        client.login("alice", PW)


def test_client_refuses_a_server_with_different_parameters(http, client):
    real_request = http.request

    def weaker(method, url, **kw):
        resp = real_request(method, url, **kw)
        if url == "/params":
            resp._content = json.dumps({**resp.json(), "kem": "ML-KEM-512"}).encode()
        return resp

    http.request = weaker
    with pytest.raises(ClientError, match="kem"):
        client.register("alice", PW)


# ---- handshake store ------------------------------------------------------------------------

def test_handshake_store_is_single_use_capped_and_expiring():
    from app.handshakes import HandshakeStore, StoreFull

    now = [0.0]
    store = HandshakeStore(ttl=10, capacity=2, clock=lambda: now[0])
    h1, _ = store.create()
    h2, _ = store.create()
    with pytest.raises(StoreFull):
        store.create()
    assert store.take(h1) is not None
    assert store.take(h1) is None            # single use
    now[0] = 11
    assert store.take(h2) is None            # expired
    store.create()                           # space again, expired entries purged
    assert len(store) == 1


def test_handshake_capacity_returns_503(http, monkeypatch):
    from app import main
    from app.handshakes import HandshakeStore

    monkeypatch.setattr(main, "store", HandshakeStore(60, 1))
    assert http.post("/channel/init").status_code == 200
    assert http.post("/channel/init").status_code == 503


def test_each_handshake_uses_a_fresh_key_pair(http):
    a, b = http.post("/channel/init").json(), http.post("/channel/init").json()
    assert a["public_key"] != b["public_key"] and a["handshake_id"] != b["handshake_id"]


def test_params_endpoint_advertises_what_the_client_checks(http):
    p = http.get("/params").json()
    assert p["kem"] == "ML-KEM-768" and p["public_key_bytes"] == 1184 and p["ciphertext_bytes"] == 1088
    assert http.post("/channel/init").headers["cache-control"] == "no-store"


def test_the_timing_dummy_password_cannot_log_you_in_as_a_nonexistent_user(client):
    from app import passwords

    for name in ("ghost_user", "alice"):
        with pytest.raises(ClientError) as err:
            client.login(name, "dummy-password-for-timing")
        assert err.value.status == 401
    assert passwords.verify_password("dummy-password-for-timing", None) is False