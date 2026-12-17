import os

import pytest

# Cheap password hashing for tests. Must be set before the app is imported.
os.environ.setdefault("PQ_SCRYPT_N", "1024")


@pytest.fixture
def http(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app import config, main
    from app.handshakes import HandshakeStore

    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "test.sqlite3"))
    monkeypatch.setattr(main, "store", HandshakeStore(config.HANDSHAKE_TTL_SECONDS, config.MAX_PENDING_HANDSHAKES))
    with TestClient(main.app) as client:
        yield client


@pytest.fixture
def client(http):
    from pqchannel.client import PQClient

    return PQClient(http)