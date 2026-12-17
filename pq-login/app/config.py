"""Central configuration. Override via environment variables."""
import os

DB_PATH = os.getenv("PQ_DB_PATH", "pq_login.sqlite3")

HANDSHAKE_TTL_SECONDS = int(os.getenv("PQ_HANDSHAKE_TTL", "60"))
MAX_PENDING_HANDSHAKES = int(os.getenv("PQ_MAX_HANDSHAKES", "10000"))
SESSION_TTL_SECONDS = int(os.getenv("PQ_SESSION_TTL", "3600"))

# scrypt cost. N=2**15, r=8 uses about 32 MiB per hash. Lower N only in tests.
SCRYPT_N = int(os.getenv("PQ_SCRYPT_N", str(2**15)))
SCRYPT_R = 8
SCRYPT_P = 1

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_BYTES = 256