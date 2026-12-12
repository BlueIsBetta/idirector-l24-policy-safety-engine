"""Human escalation queue (iDIRECTOR L24). Creator: Billy Fouts.

Escalated requests wait for a human reviewer; nothing escalated is
auto-allowed. Every enqueue/resolve writes to the hash-chain audit
log. Pure Python, no network.
"""
import itertools


class EscalationQueue:
    def __init__(self, audit=None):
        from audit import AuditLog
        self.audit = audit if audit is not None else AuditLog()
        self._ids = itertools.count(1)
        self._items = {}

    def enqueue(self, text, decision):
        if decision.get("decision") != "escalate":
            raise ValueError("only escalate decisions enter the human queue")
        item_id = "esc-%d" % next(self._ids)
        item = {"id": item_id, "text": text, "category": decision.get("category"),
                "rule_id": decision.get("rule_id"), "status": "pending",
                "reviewer": None, "resolution": None}
        self._items[item_id] = item
        self.audit.append("escalation_enqueued", {"id": item_id, "category": item["category"]})
        return item_id

    def pending_count(self):
        return sum(1 for i in self._items.values() if i["status"] == "pending")

    def resolve(self, item_id, reviewer, resolution):
        """Human resolution only: 'allow' or 'deny', reviewer named."""
        if resolution not in ("allow", "deny"):
            raise ValueError("resolution must be allow or deny")
        if not reviewer:
            raise ValueError("a named human reviewer is required; no silent allow")
        item = self._items[item_id]
        if item["status"] != "pending":
            raise ValueError("escalation already resolved")
        item["status"] = "resolved"
        item["reviewer"] = reviewer
        item["resolution"] = resolution
        self.audit.append("escalation_resolved",
                          {"id": item_id, "reviewer": reviewer, "resolution": resolution})
        return dict(item)

    def get(self, item_id):
        return dict(self._items[item_id])
