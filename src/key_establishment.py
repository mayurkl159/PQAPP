"""Algorithm 2: X25519 + ML-KEM-768 hybrid key establishment."""
import time
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from .pqc import mlkem_keygen, mlkem_encaps, mlkem_decaps

def _raw_public(key):
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

def establish_hybrid_secret():
    start = time.perf_counter()

    # Ephemeral classical X25519 contribution
    vehicle_x_sk = x25519.X25519PrivateKey.generate()
    rsu_x_sk = x25519.X25519PrivateKey.generate()
    vehicle_x_pk = vehicle_x_sk.public_key()
    rsu_x_pk = rsu_x_sk.public_key();
    classical_vehicle = vehicle_x_sk.exchange(rsu_x_pk)
    classical_rsu = rsu_x_sk.exchange(vehicle_x_pk)
    if classical_vehicle != classical_rsu:
        raise RuntimeError("X25519 shared-secret mismatch")

    # ML-KEM: RSU creates a decapsulation key; vehicle encapsulates
    kem_pk, kem_sk = mlkem_keygen()
    ciphertext, vehicle_pq_secret = mlkem_encaps(kem_pk)
    rsu_pq_secret = mlkem_decaps(kem_sk, ciphertext)
    if vehicle_pq_secret != rsu_pq_secret:
        raise RuntimeError("ML-KEM shared-secret mismatch")

    ikm = classical_vehicle + vehicle_pq_secret
    info = b"PQAPP-IoV-X25519-ML-KEM-768-hybrid-session-v1"
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info
    ).derive(ikm)

    return {
        "session_secret": derived,
        "ciphertext": bytes(ciphertext),
        "kem_public_key": bytes(kem_pk),
        "elapsed_ms": (time.perf_counter() - start) * 1000.0,
    }
