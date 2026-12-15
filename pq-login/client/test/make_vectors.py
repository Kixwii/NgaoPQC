"""Regenerate client/test/vectors.json from the Python server's own message builders.

The browser client must produce exactly these bytes or the server rejects every
signature. The JS tests check the client against this file; tests/test_interop.py
checks that this file still matches the server. If the server's message format
changes on purpose, rerun:   python client/test/make_vectors.py
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app import config, crypto  # noqa: E402

CASES = [
    {"name": "basic", "rp_id": "localhost", "username": "alice",
     "challenge": bytes(range(32)), "public_key": bytes(range(16))},
    {"name": "longer names", "rp_id": "login.example.com", "username": "Bob_the.Builder-99",
     "challenge": bytes(reversed(range(32))), "public_key": bytes([255] * 40)},
]

vectors = []
for case in CASES:
    config.RP_ID = case["rp_id"]
    vectors.append({
        "name": case["name"],
        "rp_id": case["rp_id"],
        "username": case["username"],
        "challenge_hex": case["challenge"].hex(),
        "public_key_hex": case["public_key"].hex(),
        "login_message_hex": crypto.build_message(case["challenge"], case["username"]).hex(),
        "register_message_hex": crypto.build_register_message(case["username"], case["public_key"]).hex(),
    })

out = pathlib.Path(__file__).with_name("vectors.json")
out.write_text(json.dumps(vectors, indent=2) + "\n")
print(f"wrote {len(vectors)} vectors to {out}")