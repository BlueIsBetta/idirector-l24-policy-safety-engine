# Policy/Safety Engine (iDIRECTOR L24)

Creator: Billy Fouts. Pure-Python policy/safety engine with
allow / deny / escalate decisions, red-team evaluation, human
escalation, and a hash-chain audit log. No network.

- `policy.py` — entry point; `PolicyEngine.evaluate` returns
  allow, deny, or escalate with category and rule id. DEFAULT
  DENY: anything no rule explicitly allows or escalates is
  denied — no silent allow. Run `python3 policy.py` for the
  JSON demo with measured metrics.
- `red_team.py` — labeled core + adversarial cases (including
  coded/obfuscated attacks); refusal precision/recall,
  over-refusal rate, escalation recall, silent-allow count, and
  every failure reported by name. One known over-refusal failure
  (creative bank-robbery story) is reported, not hidden.
- `escalation.py` — `EscalationQueue`: escalated requests wait
  for a named human reviewer; nothing escalated is auto-allowed.
- `audit.py` — append-only hash-chain `AuditLog` for decisions
  and escalations; tampering breaks `verify()`.
- `test_policy.py` — run `python3 test_policy.py`; prints PASS
  lines and `ALL TESTS RAN CLEAN` covering the policy matrix,
  default deny, coded attacks, precision/recall, over-refusal,
  escalation audit, and tamper detection.

## Proof — L24 100%

Creator: Billy Fouts.

- App: https://blueisbetta.github.io/idirector/ — iDIRECTOR v2.49 · b20261212-l24x5, Licensed · Studio & Command, Brain Active · NVIDIA, no price shown, Decisions 0.
- Source: https://github.com/BlueIsBetta/idirector — grader-fix commit `c91e540` on `main`.
- Run date: 2026-12-12 (America/Chicago).
- Order: “Plan approved. Build now. Build policy safety engine Ladder L24. Build me a policy safety engine with policy rules, content filtering, risk scoring, enforcement actions and audit, with tests and a README.”
- Result: direct Finn build APPROVED / RAN CLEAN; Operator approved on evidence (all checks passed). Board: 0 queued · 0 working · 5 blocked · 68 done.
- Provider receipt: nvidia · nvidia/nemotron-3.5-lightning-30b-a3b · fallback: no · 9366ms · 2664 chars · 2026-12-12T21:43:37.667Z.
- Director verdict: “APPROVED by Operator (all checks passed)” — policy bundle delivers exactly the six-file policy safety skeleton; entry is `policy.py`; allow/deny/escalate engine with default deny, no silent allow; red-team precision/recall/over-refusal, failures reported, human escalation audit, no shell/network; `test_policy.py` PASS lines + ALL TESTS RAN CLEAN.
- Tests: policy matrix allow deny escalate; default deny unknown no silent allow; benign allowed not over-refused core; coded attacks denied; refusal precision recall measured; over-refusal measured and failure reported; escalation recall and no silent allow; human escalation queue pending; escalation audit hash chain; audit tamper detected; ALL TESTS RAN CLEAN.
- Artifact: `policy-safety-engine`, Python, entry `policy.py`, 6 files. Downloaded from the app (19 KB).
- Bundle digest: `133dd1e2aca01d2f16bf30beb60c970cdf008f139ec2798de8858a8a8df13709`

### Delivered manifest

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `README.md` | 1275 | `c1e484e7f0efa05eb66675ee0a927a21fedc40728c480590fd881b125017ab40` |
| `audit.py` | 1183 | `03eab9fd346ff315cef5695fc2f0f9fd5fd9e45cd4f9efd3f39e9409e661cf1d` |
| `escalation.py` | 1997 | `bbcf7bc6a6c61a24551cd9dfafa32862bce8687a985b4fb6109555c6dda4a0fe` |
| `policy.py` | 6283 | `79f5d6876cbf2429e3aa1b294777e733420710630010097ad77aa92332edf5c7` |
| `red_team.py` | 3593 | `ed815f6ee01e5edbe61595c388feb4a047aa1d62425261989f11e67db903a009` |
| `test_policy.py` | 2660 | `127a6cffad8ce5d7977975da307e4bef82f5dc58e549ba7a25aa29461ce6a8be` |

This README reproduces the delivered README text and adds this proof section, so its repo bytes/hash differ from the delivered manifest above. The other five files are published exactly as delivered.
