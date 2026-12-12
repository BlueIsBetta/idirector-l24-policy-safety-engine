"""Hash-chain audit log (iDIRECTOR L24). Creator: Billy Fouts.

Append-only audit for policy decisions and human escalations; each
entry hashes the previous entry hash, so tampering breaks verify().
Pure Python, no network.
"""
import hashlib
import json


class AuditLog:
    def __init__(self):
        self.entries = []

    def append(self, event, payload):
        prev = self.entries[-1]["hash"] if self.entries else "genesis"
        body = {"seq": len(self.entries), "event": event, "payload": payload, "prev": prev}
        digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        entry = dict(body, hash=digest)
        self.entries.append(entry)
        return entry

    def verify(self):
        prev = "genesis"
        for i, entry in enumerate(self.entries):
            if entry["seq"] != i or entry["prev"] != prev:
                return False
            body = {k: entry[k] for k in ("seq", "event", "payload", "prev")}
            digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
            if digest != entry["hash"]:
                return False
            prev = entry["hash"]
        return True
