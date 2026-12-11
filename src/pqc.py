
from pqcrypto.sign import ml_dsa_65
from pqcrypto.kem import ml_kem_768

def _first_callable(module, names):
    for name in names:
        fn = getattr(module, name, None)
        if callable(fn):
            return fn
    raise RuntimeError(f"None of {names} are available in {module.__name__}")

def mldsa_keygen():
    return _first_callable(ml_dsa_65, ("keygen", "generate_keypair"))()

def mldsa_sign(secret_key: bytes, message: bytes) -> bytes:
    return _first_callable(ml_dsa_65, ("sign",))(secret_key, message)

def mldsa_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        result = _first_callable(ml_dsa_65, ("verify",))(public_key, message, signature)
        return result is None or result is True
    except Exception:
        return False

def mlkem_keygen():
    return _first_callable(ml_kem_768, ("keygen", "generate_keypair"))()

def mlkem_encaps(public_key: bytes):
    return _first_callable(ml_kem_768, ("encaps", "encapsulate"))(public_key)

def mlkem_decaps(secret_key: bytes, ciphertext: bytes):
    return _first_callable(ml_kem_768, ("decaps", "decapsulate"))(secret_key, ciphertext)
