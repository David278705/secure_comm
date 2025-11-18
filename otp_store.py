# otp_store.py
import time
from typing import Dict, Tuple

class OTPStore:
    """
    Almacén OTP simple en memoria con expiración.
    """
    def __init__(self, ttl_seconds: int = 120):
        self._store: Dict[str, Tuple[str, float]] = {}
        self._ttl = ttl_seconds

    def put(self, key: str, otp: str):
        self._store[key] = (otp, time.time() + self._ttl)

    def verify(self, key: str, otp: str) -> bool:
        rec = self._store.get(key)
        if not rec:
            return False
        val, expires = rec
        if time.time() > expires:
            del self._store[key]
            return False
        ok = (val == otp)
        if ok:
            del self._store[key]
        return ok