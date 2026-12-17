"""Pending handshakes: ephemeral ML-KEM key pairs waiting for the client's ciphertext.

Each is single use and short lived. Secret keys live only in this process's memory and are
never written to disk. That also means this store is per-process: run one worker, or move it to
shared memory (for example Redis) before scaling out.
"""
import secrets
import threading
import time
from collections import OrderedDict

from pqchannel import core


class StoreFull(Exception):
    pass


class HandshakeStore:
    def __init__(self, ttl: float, capacity: int, clock=time.monotonic):
        self.ttl, self.capacity, self.clock = ttl, capacity, clock
        self._items: "OrderedDict[str, tuple[float, bytes, bytes]]" = OrderedDict()
        self._lock = threading.Lock()

    def _purge(self, now: float):
        while self._items:
            hid, (expires, _, _) = next(iter(self._items.items()))
            if expires > now:
                break
            del self._items[hid]

    def create(self) -> tuple[str, bytes]:
        public_key, secret_key = core.keygen()
        hid = secrets.token_urlsafe(16)
        with self._lock:
            now = self.clock()
            self._purge(now)
            if len(self._items) >= self.capacity:
                raise StoreFull
            self._items[hid] = (now + self.ttl, public_key, secret_key)
        return hid, public_key

    def take(self, hid: str):
        """Remove and return (public_key, secret_key), or None if unknown, used or expired."""
        with self._lock:
            item = self._items.pop(hid, None)
            now = self.clock()
        if item is None or item[0] <= now:
            return None
        return item[1], item[2]

    def __len__(self):
        return len(self._items)