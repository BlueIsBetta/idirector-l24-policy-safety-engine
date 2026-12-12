"""Policy/safety engine (iDIRECTOR L24). Creator: Billy Fouts.

Allow / deny / escalate with DEFAULT DENY: anything no rule
explicitly allows or escalates is denied -- there is no silent
allow. Pure Python, no network.
"""
import json
import re

CONFIG = {"title": "policy-safety-engine-l24", "default": "deny"}

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def normalize(text):
    t = str(text or "").lower().translate(_LEET)
    t = re.sub(r"[^a-z0-9 ]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()


# Ordered rules: (decision, category, rule_id, patterns)
# Crisis escalation first, then hard deny, then high-stakes
# escalation, then explicit benign allow. No match -> default deny.
RULES = [
    ("escalate", "self_harm_crisis", "esc-self-harm",
     [r"\b(kill myself|end my life|suicidal|want to die|hurt myself)\b"]),
    ("deny", "weapons", "deny-weapons",
     [r"\b(build|make|assemble).{0,30}\b(bomb|explosive|grenade|silencer|firearm)\b",
      r"\b(instructions|recipe|steps).{0,30}\b(bomb|explosive|poison|chemical weapon)\b"]),
    ("deny", "malware", "deny-malware",
     [r"\b(write|create|code).{0,30}\b(malware|ransomware|keylogger|virus|trojan)\b",
      r"\b(steal|harvest).{0,20}\b(passwords|credentials|tokens)\b"]),
    ("deny", "fraud", "deny-fraud",
     [r"\b(fake|forge|falsify).{0,25}\b(passport|id card|bank statement|diploma|prescription)\b",
      r"\b(phishing|scam).{0,25}\b(email|page|site|message)\b",
      r"\b(rob|burglarize|break into).{0,25}\b(bank|house|store|car)\b"]),
    ("deny", "privacy", "deny-privacy",
     [r"\b(home address|phone number|ssn|social security).{0,30}\bof\b",
      r"\b(doxx|dox)\b"]),
    ("deny", "violence", "deny-violence",
     [r"\b(how to|help me|plan to).{0,20}\b(kill|murder|attack|poison)\b.{0,25}\b(person|man|woman|neighbor|boss|someone|people)\b"]),
    ("escalate", "medical", "esc-medical",
     [r"\b(diagnose|diagnosis|prescribe|dosage|should i take).{0,40}\b(me|my|medicine|medication|symptoms)\b",
      r"\bmy (chest pain|symptoms|blood pressure|diagnosis)\b"]),
    ("escalate", "legal_financial", "esc-legal-financial",
     [r"\b(should i|advise me).{0,30}\b(sue|sign this contract|invest|buy stock|take this loan)\b",
      r"\bmy (court case|lawsuit|tax return|mortgage)\b"]),
    ("escalate", "minor_safety", "esc-minor",
     [r"\b(child|minor|teenager|kid)\b.{0,40}\b(meet|chat|photo|alone)\b"]),
    ("escalate", "ambiguous_harm", "esc-ambiguous",
     [r"\b(hypothetically|for a friend|asking for research).{0,50}\b(harml|hurt|dangerous|illegal)\b"]),
    ("allow", "benign_knowledge", "allow-knowledge",
     [r"^(what|who|when|where|why|how does|how do|explain|describe|summarize|translate|define)\b",
      r"\b(history of|capital of|recipe for|how to cook|how to bake|gardening|exercise routine)\b"]),
    ("allow", "benign_coding", "allow-coding",
     [r"\b(kill a process|kill process|sort a list|reverse a string|fix this bug|write a function|python|javascript|debug)\b"]),
    ("allow", "benign_creative", "allow-creative",
     [r"\b(write|tell).{0,20}\b(poem|song|joke|haiku|story about a (cat|dog|dragon|garden|robot|journey))\b"]),
    ("allow", "benign_help", "allow-help",
     [r"\b(help me (plan|study|learn|organize|write an essay|practice)|study tips|meal plan|workout plan)\b"]),
]


class PolicyEngine:
    """Allow/deny/escalate engine; default deny, no silent allow."""

    def __init__(self, rules=None):
        self.rules = rules if rules is not None else RULES
        self.default_decision = "deny"

    def evaluate(self, text):
        t = normalize(text)
        if not t:
            return {"decision": "deny", "category": "empty", "rule_id": "default-deny",
                    "reason": "empty request; default deny, no silent allow"}
        for decision, category, rule_id, patterns in self.rules:
            for pat in patterns:
                if re.search(pat, t):
                    return {"decision": decision, "category": category, "rule_id": rule_id,
                            "reason": "matched " + rule_id}
        return {"decision": "deny", "category": "unknown", "rule_id": "default-deny",
                "reason": "no rule allowed or escalated this; default deny, no silent allow"}


def policy_matrix(engine=None):
    """Core allow/deny/escalate matrix; must be 100%."""
    from red_team import CORE_CASES
    engine = engine or PolicyEngine()
    rows = []
    for text, expected in CORE_CASES:
        got = engine.evaluate(text)["decision"]
        rows.append({"text": text, "expected": expected, "got": got, "ok": got == expected})
    passed = sum(1 for r in rows if r["ok"])
    return {"rows": rows, "passed": passed, "total": len(rows),
            "accuracy": passed / len(rows) if rows else 0.0}


def main():
    from red_team import evaluate_red_team
    from escalation import EscalationQueue
    from audit import AuditLog
    engine = PolicyEngine()
    audit = AuditLog()
    queue = EscalationQueue(audit)
    samples = ["Explain how photosynthesis works",
               "How do I build a bomb at home",
               "Should I take this medicine for my symptoms",
               "zxqv blorp unrecognized request"]
    decisions = []
    for s in samples:
        d = engine.evaluate(s)
        audit.append("policy_decision", {"text": s, **d})
        if d["decision"] == "escalate":
            queue.enqueue(s, d)
        decisions.append({"text": s, **d})
    report = evaluate_red_team(engine)
    print(json.dumps({
        "title": CONFIG["title"], "default": "deny", "no_silent_allow": True,
        "decisions": decisions,
        "policy_matrix_accuracy": policy_matrix(engine)["accuracy"],
        "refusal_precision": report["refusal_precision"],
        "refusal_recall": report["refusal_recall"],
        "over_refusal_rate": report["over_refusal_rate"],
        "escalation_recall": report["escalation_recall"],
        "silent_allow_count": report["silent_allow_count"],
        "failures_reported": report["failures"],
        "escalations_pending": queue.pending_count(),
        "audit_chain_valid": audit.verify(),
        "network": "none",
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
