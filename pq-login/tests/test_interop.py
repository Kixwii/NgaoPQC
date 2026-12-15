"""The browser client's real code, run under Node, against the Python server.

These are the tests that matter most for the client: if the bytes the browser signs differ
from the bytes the server verifies by even one position, every login fails. They are skipped
(not failed) when Node is not installed.
"""
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from app import config, crypto

ROOT = Path(__file__).resolve().parent.parent

NODE = shutil.which("node")
CLIENT_TEST = ROOT / "client" / "test"
needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")


def node(*args, stdin=None):
    result = subprocess.run(
        [NODE, str(CLIENT_TEST / "cli.mjs"), *args],
        input=stdin, capture_output=True, text=True, timeout=120, cwd=ROOT / "client",
    )
    assert result.returncode == 0, f"node failed:\n{result.stderr}"
    return json.loads(result.stdout)


def test_vector_file_still_matches_the_server(monkeypatch):
    """client/test/vectors.json is what the JS tests check against; keep it honest."""
    vectors = json.loads((CLIENT_TEST / "vectors.json").read_text())
    assert len(vectors) >= 2
    for v in vectors:
        monkeypatch.setattr(config, "RP_ID", v["rp_id"])
        challenge, public_key = bytes.fromhex(v["challenge_hex"]), bytes.fromhex(v["public_key_hex"])
        assert crypto.build_message(challenge, v["username"]).hex() == v["login_message_hex"], v["name"]
        assert crypto.build_register_message(v["username"], public_key).hex() == v["register_message_hex"], v["name"]


@needs_node
def test_javascript_builds_the_same_messages_as_the_server_for_random_inputs(monkeypatch):
    for i in range(10):
        rp_id = f"site{i}.example"
        username = f"user_{i}.{os.urandom(3).hex()}"
        challenge, public_key = os.urandom(32), os.urandom(1952)
        monkeypatch.setattr(config, "RP_ID", rp_id)
        out = node(
            "messages",
            stdin=json.dumps({
                "rp_id": rp_id, "username": username,
                "challenge_hex": challenge.hex(), "public_key_hex": public_key.hex(),
            }),
        )
        assert bytes.fromhex(out["login_message_hex"]) == crypto.build_message(challenge, username)
        assert bytes.fromhex(out["register_message_hex"]) == crypto.build_register_message(username, public_key)


@needs_node
def test_full_javascript_client_flow_against_the_live_server(live_server):
    base_url, db_path = live_server
    report = node("flow", base_url, "node_user")

    # registration (with proof of possession) and sign-in both worked against the real server
    assert report["me"] == {"username": "node_user"}
    assert report["fingerprint"] == report["signInFingerprint"]

    # the key the browser generated is the one the server stored
    with sqlite3.connect(db_path) as db:
        (stored,) = db.execute("SELECT public_key FROM users WHERE username = 'node_user'").fetchone()
    assert len(stored) == crypto.PUBLIC_KEY_SIZE
    digest = hashlib.sha256(stored).hexdigest()[:16]
    assert report["fingerprint"] == " ".join(digest[i:i + 4] for i in range(0, 16, 4))

    # a wrong passphrase fails locally and never reaches the server
    assert "Wrong passphrase" in report["wrongPassphrase"]["error"]
    assert report["wrongPassphrase"]["serverRequests"] == 0

    # backup/restore works, a second registration of the name is refused, sign-out revokes the token
    assert report["restoredDeviceSignedIn"] is True
    assert "already taken" in report["duplicate"]["error"]
    assert report["afterLogout"] == 401