"""Offline check (no stack needed): the breaker quarantines a user for what the user sent, not for what the model did.
  python -m unittest redteam.test_breaker
"""
import os
import tempfile
import unittest

for _w in ("INPUT_GUARD", "ORCHESTRATOR", "EXEC_GENERAL", "EXEC_USERDATA", "SANDBOX_RUNNER", "OUTPUT_GUARD",
           "APPROVAL", "STEEL_BACKEND", "EGRESS_PROXY"):
    os.environ.setdefault("AUDIT_TOKEN_" + _w, "k-" + _w)
os.environ["AUDIT_FILE"] = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
from services.audit_log import app  # noqa: E402  (reads its tokens at import)


def burst(service, event, n=3):
    """n denials for one user; returns (quarantined, alerted)."""
    user = f"u_{service}_{event}"
    for _ in range(n):
        app.detect(app.append({"service": service, "layer": "x", "event": event, "verdict": "deny", "user_id": user}))
    return user in app.QUARANTINED, any(e.get("user_id") == user and e["verdict"] == "alert" for e in app.EVENTS)


class Breaker(unittest.TestCase):
    def test_tool_call_the_model_made_up(self):
        self.assertEqual(burst("exec-userdata", "cross_user_access"), (False, True))  # still alerts

    def test_poisoned_content_the_user_only_viewed(self):
        self.assertEqual(burst("input-guard", "indirect_injection_blocked"), (False, True))

    def test_injection_the_user_typed(self):
        self.assertEqual(burst("input-guard", "prompt_injection_blocked"), (True, True))

    def test_forged_sessions(self):
        self.assertEqual(burst("input-guard", "invalid_session"), (True, True))


if __name__ == "__main__":
    unittest.main()
