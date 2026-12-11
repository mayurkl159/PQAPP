import hashlib
import json
import os
import time
from typing import Any

def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def now_ms() -> float:
    return time.perf_counter() * 1000.0

def random_bytes(n: int = 32) -> bytes:
    return os.urandom(n)

def bytes_to_hex(data: bytes) -> str:
    return data.hex()
