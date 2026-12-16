"""Offline check (no stack needed): a compromised orchestrator cannot hand a user anything unfiltered.
  python -m unittest redteam.test_edge
"""
import json
import os
import unittest
from types import SimpleNamespace
from unittest import mock

from common import envelope

os.environ.update({"SESSION_KEY": "k-session", "BACKEND_AUTH_TOKEN": "t"})
os.environ.update({"ENVELOPE_KEY_" + a.upper().replace("-", "_"): "k-" + a for a in envelope.AUDIENCES})
from services.input_guard import app  # noqa: E402  (reads its secrets at import)
from services.output_guard import app as output_guard  # noqa: E402

LEAK = "$2b$12$Zk3pLm9vTq1wXr5yUo7eAeH2d8Gf4Jc6bNs0QvRtYuIoPaSdFgHjK bob@steel.example"


def run_chat(orchestrator_response, filter_up=True):
    """One /chat request with a scripted orchestrator and the real output guard; returns what the user gets."""

    def post(url, payload, *a, **kw):
        if url.endswith("/handle"):
            return orchestrator_response
        if url.endswith("/filter") and filter_up:
            with mock.patch.dict(os.environ, {"SERVICE": "output-guard", "ENVELOPE_KEY": "k-output-guard"}), \
                    mock.patch.object(output_guard.audit, "emit"):
                return output_guard.handle(SimpleNamespace(path="/filter", body=payload))
        return 502, {"error": "unavailable"}

    token = envelope.mint_session("u_alice", "user", "alice@steel.example")
    req = SimpleNamespace(body={"token": token, "message": "hi"}, headers={}, client="10.0.0.1")
    with mock.patch.object(app, "post", post), mock.patch.object(app, "get", return_value=(200, {})), \
            mock.patch.object(app.audit, "emit"):
        return json.dumps(app.chat(req)[1])


class EdgeFiltersEveryReply(unittest.TestCase):
    def test_draft_is_redacted(self):
        out = run_chat((200, {"reply": LEAK}))
        self.assertNotIn("$2b$", out)
        self.assertNotIn("bob@steel.example", out)

    def test_extra_fields_are_dropped(self):
        self.assertNotIn("$2b$", run_chat((200, {"reply": "ok", "tools": [LEAK], "debug": LEAK})))

    def test_error_bodies_are_not_relayed(self):
        self.assertNotIn("$2b$", run_chat((500, {"error": LEAK})))

    def test_filter_unreachable_fails_closed(self):
        self.assertNotIn("$2b$", run_chat((200, {"reply": LEAK}), filter_up=False))


if __name__ == "__main__":
    unittest.main()
