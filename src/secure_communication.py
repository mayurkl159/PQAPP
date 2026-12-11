"""Algorithm 4: AEAD-protected records and replay protection."""
import os
import time
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

class SecureChannel:
    def __init__(self, key: bytes, session_id: str):
        self.aead = ChaCha20Poly1305(key)
        self.session_id = session_id
        self.send_sequence = 0
        self.last_received = -1

    def encrypt(self, plaintext: bytes):
        seq = self.send_sequence
        self.send_sequence += 1
        nonce = os.urandom(12)
        aad = f"{self.session_id}:{seq}:v2r".encode()
        ciphertext = self.aead.encrypt(nonce, plaintext, aad)
        return {"session_id": self.session_id, "sequence": seq,
                "nonce": nonce.hex(), "ciphertext": ciphertext.hex(),
                "direction": "v2r"}

    def decrypt(self, record):
        if record["session_id"] != self.session_id:
            raise ValueError("Unknown session")
        seq = int(record["sequence"])
        if seq <= self.last_received:
            raise ValueError("Replay or out-of-order record rejected")
        nonce = bytes.fromhex(record["nonce"])
        ciphertext = bytes.fromhex(record["ciphertext"])
        aad = f"{self.session_id}:{seq}:v2r".encode()
        plaintext = self.aead.decrypt(nonce, ciphertext, aad)
        self.last_received = seq
        return plaintext

def transmit_test_message(key, session_id, message):
    start = time.perf_counter()
    sender = SecureChannel(key, session_id)
    receiver = SecureChannel(key, session_id)
    record = sender.encrypt(message)
    recovered = receiver.decrypt(record)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    if recovered != message:
        raise RuntimeError("Recovered message mismatch")
    serialized_size = len(record["session_id"].encode()) + 8 + 12 + len(bytes.fromhex(record["ciphertext"]))
    return record, elapsed_ms, serialized_size
