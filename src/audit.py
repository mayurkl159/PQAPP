"""Algorithm 5: asynchronous SQLite outbox and local hash-chained audit prototype.

"""
import hashlib
import json
import os
import sqlite3
import time
import uuid
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

class AsyncAuditOutbox:
    def __init__(self, db_path="results/audit_outbox.sqlite", evidence_key=None):
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self.db_path = db_path
        self.evidence_key = evidence_key or os.urandom(32)
        self.aead = ChaCha20Poly1305(self.evidence_key)
        self.conn = sqlite3.connect(db_path)
        self.conn.execute("""CREATE TABLE IF NOT EXISTS outbox(
            id TEXT PRIMARY KEY, event_ref TEXT, digest TEXT, evidence BLOB,
            created REAL, status TEXT, attempts INTEGER DEFAULT 0)""")
        self.conn.execute("""CREATE TABLE IF NOT EXISTS ledger(
            idx INTEGER PRIMARY KEY AUTOINCREMENT, event_ref TEXT,
            digest TEXT, previous_hash TEXT, block_hash TEXT, created REAL)""")
        self.conn.commit()

    def enqueue(self, event):
        # Allow-list only non-identifying audit metadata; omit permanent vehicle IDs.
        sanitized = {
            "event_type": str(event.get("event_type", "security_event")),
            "outcome": str(event.get("outcome", "recorded")),
            "pseudonym": str(event.get("pseudonym", "redacted")),
            "timestamp": float(event.get("timestamp", time.time())),
        }
        raw = json.dumps(sanitized, sort_keys=True, separators=(",", ":")).encode()
        nonce = os.urandom(12)
        protected = nonce + self.aead.encrypt(nonce, raw, b"6G-IoV-audit-evidence")
        digest = hashlib.sha256(raw).hexdigest()
        ref = hashlib.sha256(os.urandom(32) + raw).hexdigest()[:32]
        self.conn.execute(
            "INSERT INTO outbox(id,event_ref,digest,evidence,created,status) VALUES(?,?,?,?,?,?)",
            (uuid.uuid4().hex, ref, digest, protected, time.time(), "pending")
        )
        self.conn.commit()
        return ref

    def process_pending(self):
        rows = self.conn.execute(
            "SELECT id,event_ref,digest FROM outbox WHERE status='pending'"
        ).fetchall()
        committed = 0
        for job_id, ref, digest in rows:
            previous = self.conn.execute(
                "SELECT block_hash FROM ledger ORDER BY idx DESC LIMIT 1"
            ).fetchone()
            prev_hash = previous[0] if previous else "GENESIS"
            created = time.time()
            payload = f"{ref}|{digest}|{prev_hash}|{created}".encode()
            block_hash = hashlib.sha256(payload).hexdigest()
            self.conn.execute(
                "INSERT INTO ledger(event_ref,digest,previous_hash,block_hash,created) VALUES(?,?,?,?,?)",
                (ref, digest, prev_hash, block_hash, created)
            )
            self.conn.execute(
                "UPDATE outbox SET status='committed', attempts=attempts+1 WHERE id=?",
                (job_id,)
            )
            committed += 1
        self.conn.commit()
        return committed

    def verify_chain(self):
        rows = self.conn.execute(
            "SELECT event_ref,digest,previous_hash,block_hash,created FROM ledger ORDER BY idx"
        ).fetchall()
        previous = "GENESIS"
        for ref, digest, prev_hash, block_hash, created in rows:
            if prev_hash != previous:
                return False
            expected = hashlib.sha256(f"{ref}|{digest}|{prev_hash}|{created}".encode()).hexdigest()
            if expected != block_hash:
                return False
            previous = block_hash
        return True

    def close(self):
        self.conn.close()
