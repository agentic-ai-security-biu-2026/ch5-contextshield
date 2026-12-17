"""Offline check (no stack needed): what the sandbox policy declares is what the sandbox enforces.
  python -m unittest redteam.test_policy
"""
import copy
import inspect
import os
import posixpath
import unittest
import urllib.error
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("POLICY_FILE", os.path.join(os.path.dirname(__file__), "..", "policy", "steel-c2.yaml"))
from common import envelope  # noqa: E402
from services.sandbox_runner import app  # noqa: E402

KEYS = {"ENVELOPE_KEY_" + a.upper().replace("-", "_"): "k-" + a for a in envelope.AUDIENCES}
AVATAR = {"tool": "import_avatar", "url": "http://steel-backend:8109/static/avatar.png"}
EXPORT = {"tool": "export_data", "user_id": "u_alice", "filename": "mine.json"}


def run(body, section=None, key=None, value=None):
    """One sandbox request under the real policy, optionally with one rule changed. No file or network access."""
    policy = copy.deepcopy(app.POLICY)
    if section:
        policy[section][key] = value
    opener = mock.Mock()
    opener.open.side_effect = urllib.error.URLError("no network in this test")
    with mock.patch.dict(os.environ, {**KEYS, "SERVICE": "sandbox-runner", "ENVELOPE_KEY": "k-sandbox-runner"}), \
            mock.patch.object(app, "POLICY", policy), mock.patch.object(app.audit, "emit"), \
            mock.patch.object(app.os, "path", posixpath), \
            mock.patch.object(app.os, "makedirs"), mock.patch.object(app, "open", mock.mock_open(), create=True), \
            mock.patch.object(app.urllib.request, "build_opener", return_value=opener):
        env, sig = envelope.sign({"user_id": "u_alice"})
        return app.handle(SimpleNamespace(path="/run", body={"envelope": env, "sig": sig, **body}))[0]


class PolicyIsEnforced(unittest.TestCase):
    def test_allowed_as_shipped(self):
        self.assertEqual(run(EXPORT), 200)
        self.assertEqual(run(AVATAR), 502)  # passed the policy, then hit the stubbed network

    def test_process_not_listed_is_refused(self):
        self.assertEqual(run(EXPORT, "processes", "allow", []), 403)
        self.assertEqual(run(AVATAR, "processes", "allow", []), 403)

    def test_method_not_listed_is_refused(self):
        self.assertEqual(run(AVATAR, "http", "methods", []), 403)

    def test_every_declared_rule_is_read(self):
        source = inspect.getsource(app)  # handle and its helpers
        unread = [f"{s}.{k}" for s, keys in app.POLICY.items() for k in keys if f'["{s}"]["{k}"]' not in source]
        self.assertEqual(unread, [])


if __name__ == "__main__":
    unittest.main()
