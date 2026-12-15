"""Shared fixtures: a real server process for the tests that talk to it over HTTP."""
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def live_server(tmp_path_factory):
    """Run the real app under uvicorn on a free port; yield (base_url, db_path).

    The page's own hostname is the relying-party id the client signs over, so the
    server is configured for 127.0.0.1 and tests use that exact hostname.
    """
    port = free_port()
    db_path = tmp_path_factory.mktemp("live") / "live.sqlite3"
    env = {**os.environ, "PQ_DB_PATH": str(db_path), "PQ_RP_ID": "127.0.0.1"}
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError("server exited early:\n" + proc.stdout.read().decode())
            try:
                urllib.request.urlopen(base_url + "/params", timeout=1).read()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("server did not start in time")
        yield base_url, db_path
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()