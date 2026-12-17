"""Shared pieces of the encrypted login channel: key derivation, framing, AES-GCM.

The key exchange is ML-KEM-768 from the `pqcrypto` package. The toy code in `lattice/` is never
imported here.
"""