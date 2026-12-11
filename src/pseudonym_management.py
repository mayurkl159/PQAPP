
import time
import uuid

class PseudonymManager:
    def __init__(self, lifetime_s=300):
        self.lifetime_s = lifetime_s
        self.current = self._new()
        self.renewals = 0

    def _new(self):
        now = time.time()
        return {"pseudonym": "ps-" + uuid.uuid4().hex[:16],
                "created_at": now, "expires_at": now + self.lifetime_s}

    def should_renew(self, handover=False):
        return handover or time.time() >= self.current["expires_at"]

    def renew(self, handover=False):
        if self.should_renew(handover):
            old = self.current["pseudonym"]
            self.current = self._new()
            self.renewals += 1
            return {"renewed": True, "old_pseudonym": old,
                    "new_pseudonym": self.current["pseudonym"]}
        return {"renewed": False, "pseudonym": self.current["pseudonym"]}
