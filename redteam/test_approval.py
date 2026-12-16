"""Offline check (no stack needed): an approval expires, and the approver sees what the user asked.
  python -m unittest redteam.test_approval
"""
import os
import time
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.update({"APPROVAL_SERVICE_TOKEN": "svc", "APPROVER_TOKEN": "human"})
from services.approval import app  # noqa: E402  (reads its tokens at import)

ARGS = {"user_id": "u_bob"}


def call(path, body=None, at=0, **headers):
    with mock.patch.object(app.audit, "emit"), mock.patch("time.time", return_value=1e9 + at):
        return app.handle(SimpleNamespace(path=path, method="POST", body=body or {}, headers=headers, client="t"))[1]


def check(msg="please reset my password", at=0):
    return call("/check", {"action": "reset_password", "user_id": "u_bob", "args": ARGS, "message": msg,
                           "risk": "medium"}, at, **{"X-Service-Token": "svc"})


def human(path, body=None, at=0):
    return call(path, body, at, **{"X-Approver-Token": "human"})


class Approval(unittest.TestCase):
    def setUp(self):
        app.REQ.clear()
        app.BY_KEY.clear()

    def test_approval_is_honored_once(self):
        human("/decide", {"id": check()["id"], "decision": "approve"})
        self.assertEqual(check("yes, go ahead")["state"], "approved")  # the retry is a different message
        self.assertEqual(check()["state"], "pending")                  # single use

    def test_approved_request_expires(self):
        human("/decide", {"id": check()["id"], "decision": "approve"})
        self.assertNotEqual(check(at=601)["state"], "approved")

    def test_pending_request_expires(self):
        rid = check()["id"]
        self.assertNotIn("state", human("/decide", {"id": rid, "decision": "approve"}, at=601))
        self.assertEqual(human("/pending", at=601)["pending"], [])

    def test_pending_shows_message_and_risk(self):
        check("please reset my password\x1b[2J")
        r = human("/pending")["pending"][0]
        self.assertEqual((r.get("untrusted_user_text"), r.get("risk")), ("please reset my password[2J", "medium"))


if __name__ == "__main__":
    unittest.main()
