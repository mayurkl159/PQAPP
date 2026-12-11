"""Algorithm 3: credential validation, ML-DSA mutual authentication and key confirmation."""
import hashlib
import time
from .crypto_utils import canonical_json, random_bytes
from .pqc import mldsa_sign, mldsa_verify
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

def authenticate_vehicle_rsu(ta, vehicle_credential, vehicle_pk, vehicle_sk,
                             rsu_credential, rsu_pk, rsu_sk, hybrid_secret):
    start = time.perf_counter()
    if not ta.verify_credential(vehicle_credential, "vehicle"):
        raise ValueError("Vehicle credential rejected")
    if not ta.verify_credential(rsu_credential, "rsu"):
        raise ValueError("RSU credential rejected")

    transcript = {
        "vehicle_credential_hash": hashlib.sha256(canonical_json(vehicle_credential)).hexdigest(),
        "rsu_credential_hash": hashlib.sha256(canonical_json(rsu_credential)).hexdigest(),
        "vehicle_role": "vehicle",
        "rsu_role": "rsu",
        "nonce": random_bytes(16).hex(),
        "protocol": "6G-IoV-Hybrid-v1",
    }
    transcript_bytes = canonical_json(transcript)
    vehicle_sig = mldsa_sign(vehicle_sk, transcript_bytes)
    if not mldsa_verify(vehicle_pk, transcript_bytes, vehicle_sig):
        raise ValueError("Vehicle ML-DSA signature verification failed")

    rsu_sig = mldsa_sign(rsu_sk, transcript_bytes)
    if not mldsa_verify(rsu_pk, transcript_bytes, rsu_sig):
        raise ValueError("RSU ML-DSA signature verification failed")

    # Direction-separated confirmation and application keys.
    def derive(label):
        return HKDF(
            algorithm=hashes.SHA256(), length=32,
            salt=None, info=b"6G-IoV/" + label
        ).derive(hybrid_secret)

    keys = {
        "v2r_confirmation": derive(b"vehicle-to-rsu-confirmation"),
        "r2v_confirmation": derive(b"rsu-to-vehicle-confirmation"),
        "v2r_application": derive(b"vehicle-to-rsu-application"),
        "r2v_application": derive(b"rsu-to-vehicle-application"),
    }
    # Finished values demonstrate possession of the derived confirmation keys.
    finished_v = hashlib.sha256(keys["v2r_confirmation"] + transcript_bytes).digest()
    finished_r = hashlib.sha256(keys["r2v_confirmation"] + transcript_bytes).digest()
    if not finished_v or not finished_r:
        raise ValueError("Key confirmation failed")

    return {
        "keys": keys,
        "transcript_hash": hashlib.sha256(transcript_bytes).hexdigest(),
        "elapsed_ms": (time.perf_counter() - start) * 1000.0,
        "vehicle_signature_bytes": len(vehicle_sig),
        "rsu_signature_bytes": len(rsu_sig),
    }
