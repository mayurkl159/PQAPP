
"""Algorithm 1: TA registration and pseudonym credential provisioning."""

import time
import uuid

from .crypto_utils import canonical_json
from .pqc import mldsa_keygen, mldsa_sign, mldsa_verify


class TrustedAuthority:
    def __init__(self):
        self.ta_pk, self.ta_sk = mldsa_keygen()
        self.registry = {}
        self.revoked = set()

    def register_endpoint(
        self,
        permanent_id: str,
        role: str,
        pseudonym_lifetime_s: int = 86400
    ):
        if role not in ("vehicle", "rsu"):
            raise ValueError("role must be vehicle or rsu")

        endpoint_pk, endpoint_sk = mldsa_keygen()

        now = time.time()
        pseudonym = f"ps-{uuid.uuid4().hex[:16]}"

        body = {
            "permanent_id": permanent_id,
            "role": role,
            "pseudonym": pseudonym,
            "public_key": bytes(endpoint_pk).hex(),
            "issued_at": now,
            "expires_at": now + pseudonym_lifetime_s,
            "credential_id": uuid.uuid4().hex,
        }

        signature = mldsa_sign(
            self.ta_sk,
            canonical_json(body)
        )

        credential = {
            "body": body,
            "ta_signature": bytes(signature).hex()
        }

        self.registry[permanent_id] = {
            "credential": credential,
            "public_key": endpoint_pk,
            "secret_key": endpoint_sk,
        }

        return credential, endpoint_pk, endpoint_sk

    def verify_credential(self, credential, expected_role=None):
        try:
            body = credential["body"]
            sig = bytes.fromhex(credential["ta_signature"])

            if body["credential_id"] in self.revoked:
                return False

            if body["expires_at"] <= time.time():
                return False

            if expected_role and body["role"] != expected_role:
                return False

            return mldsa_verify(
                self.ta_pk,
                canonical_json(body),
                sig
            )

        except Exception:
            return False

    def revoke_credential(self, credential):
        self.revoked.add(
            credential["body"]["credential_id"]
        )
