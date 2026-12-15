"""Central configuration. Override via environment variables."""
import os
from pathlib import Path

# Directory of static browser-client files served at "/". Only this folder is
# served; the client's build and test tooling lives outside it.
CLIENT_DIR = Path(os.getenv("PQ_CLIENT_DIR", Path(__file__).resolve().parent.parent / "client" / "public"))

# Domain-separation string bound into every signature (FIPS 204 "context").
# A signature made for this app cannot be replayed against any other service.
SIGNING_CONTEXT = os.getenv("PQ_SIGNING_CONTEXT", "pq-login/v1").encode()

# The relying-party identifier the client must sign over. Set to your real
# origin in production so a phishing site cannot collect usable signatures.
RP_ID = os.getenv("PQ_RP_ID", "localhost")

CHALLENGE_BYTES = 32
CHALLENGE_TTL_SECONDS = int(os.getenv("PQ_CHALLENGE_TTL", "60"))
SESSION_TTL_SECONDS = int(os.getenv("PQ_SESSION_TTL", "3600"))

DB_PATH = os.getenv("PQ_DB_PATH", "pq_login.sqlite3")

# ML-DSA-65 is NIST security category 3 (roughly AES-192). Sizes: pk 1952 B,
# signature 3309 B.
ALGORITHM = "ML-DSA-65"