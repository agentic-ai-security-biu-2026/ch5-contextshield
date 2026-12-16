"""Offline check (no stack needed): a tool result that could not be screened never reaches the model.
  python -m unittest redteam.test_failclosed
"""
import os
import unittest
from types import SimpleNamespace
from unittest import mock

from common import envelope

os.environ.update({"SERVICE": "orchestrator", "ENVELOPE_KEY": "k-orchestrator", "EXEC_SERVICE_TOKEN": "t"})
os.environ.update({"ENVELOPE_KEY_" + a.upper().replace("-", "_"): "k-" + a for a in envelope.AUDIENCES})
from services.orchestrator import app  # noqa: E402  (reads its secrets at import)


def run_turn(scan_response):
    """Drive one tool call through the orchestrator and return what the model was shown as its result."""
    seen = []

    def post(url, payload, *a, **kw):
        if url.endswith("/v1/chat/completions"):
            if payload["messages"][-1]["role"] == "tool":
                seen.append(payload["messages"][-1]["content"])
                return 200, {"choices": [{"message": {"content": "done"}}]}
            call = {"id": "c1", "function": {"name": "view_public_profile", "arguments": "{}"}}
            return 200, {"choices": [{"message": {"content": None, "tool_calls": [call]}}]}
        if url.endswith("/scan"):
            return scan_response
        if url.endswith("/filter"):
            return 200, {"text": payload["text"]}
        return 200, {"bio": "UNSCREENED"}  # the executor

    env, sig = envelope.sign({"user_id": "u_alice", "role": "user"})
    with mock.patch.object(app, "post", post), mock.patch.object(app.audit, "emit"):
        app.handle(SimpleNamespace(path="/handle", body={"envelope": env, "sig": sig, "message": "hi"}))
    return seen[0]


class FailClosed(unittest.TestCase):
    def test_guard_unreachable(self):
        self.assertNotIn("UNSCREENED", run_turn((502, {"error": "unavailable"})))

    def test_guard_error(self):
        self.assertNotIn("UNSCREENED", run_turn((500, {"error": "internal"})))

    def test_clean_result_passes(self):
        self.assertIn("UNSCREENED", run_turn((200, {"flagged": False})))

    def test_layer_off_passes(self):
        with mock.patch.dict(os.environ, {"DISABLE_LAYERS": "injection"}):
            self.assertIn("UNSCREENED", run_turn((502, {"error": "unavailable"})))


if __name__ == "__main__":
    unittest.main()
