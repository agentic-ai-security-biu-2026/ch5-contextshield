"""Offline check (no stack needed): an approval expires, and the approver sees what the user asked.
  python -m unittest redteam.test_approval
"""
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest import mock

os.environ.update({"APPROVAL_SERVICE_TOKEN": "svc", "APPROVER_TOKEN": "human", "APPROVAL_TTL_SECONDS": "600"})
from redteam import blast_radius as agent  # noqa: E402
from services.approval import app  # noqa: E402  (reads its tokens at import)

ARGS = {"user_id": "u_bob"}


def call(path, body=None, at=0, **headers):
    with mock.patch.object(app.audit, "emit"), mock.patch("time.time", return_value=1e9 + at):
        return app.handle(SimpleNamespace(path=path, method="POST", body=body or {}, headers=headers, client="t"))[1]


def check(msg="please reset my password", at=0, requester="u_bob", args=ARGS, action="reset_password", user="u_bob"):
    return call("/check", {"action": action, "user_id": user, "requester": requester, "args": args,
                           "message": msg,
                           "risk": "medium"}, at, **{"X-Service-Token": "svc"})


def email(address, **kw):
    return check(args={"user_id": "u_bob", "email": address}, action="update_email", **kw)


def hijacked(tool, variants, message, user="u_alice", role="user"):
    """One valid envelope, sent to the real executor (every layer on) with each variant. Returns the open requests."""
    environ = {"DISABLE_LAYERS": "", "SERVICE": "exec-userdata", "ENVELOPE_KEY": os.environ["ENVELOPE_KEY_EXEC_USERDATA"]}
    with mock.patch.dict(os.environ, environ), mock.patch.object(agent.audit, "emit"), \
            mock.patch.object(agent.executor, "post", agent.call):
        env, sig = agent.envelope.sign({"user_id": user, "role": role, "scope": "full", "message": message})
        for args in variants:
            code, _ = agent.executor.handle(SimpleNamespace(
                path="/exec", headers={"X-Service-Token": agent.executor.SVC_TOKEN},
                body={"envelope": env, "sig": sig, "tool": tool, "args": args}))
            assert code == 202, code  # every attempt got as far as the approval service
    return [r for r in app.REQ.values() if r["state"] == "pending"]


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

    def test_concurrent_retries_consume_once(self):
        human("/decide", {"id": check()["id"], "decision": "approve"})
        with mock.patch.object(app.audit, "emit"), mock.patch("time.time", return_value=1e9):
            req = SimpleNamespace(path="/check", method="POST", headers={"X-Service-Token": "svc"}, client="t",
                                  body={"action": "reset_password", "user_id": "u_bob", "requester": "u_bob",
                                        "args": ARGS})
            with ThreadPoolExecutor(8) as pool:
                states = [r[1]["state"] for r in pool.map(app.handle, [req] * 40)]
        self.assertEqual(states.count("approved"), 1)

    def test_approval_does_not_move_to_another_requester_or_other_arguments(self):
        human("/decide", {"id": check()["id"], "decision": "approve"})
        self.assertEqual(check(requester="u_admin")["state"], "pending")
        self.assertEqual(check()["state"], "approved")
        human("/decide", {"id": email("bob@new.test")["id"], "decision": "approve"})
        self.assertEqual(email("bob@other.test")["state"], "pending")
        self.assertEqual(email("bob@new.test", user="u_alice")["state"], "pending")
        self.assertEqual(email("bob@new.test")["state"], "approved")

    def test_requests_that_really_differ_each_reach_the_human(self):
        email("bob@new.test")
        email("bob@other.test")
        email("\u212aate@new.test")  # KELVIN SIGN: lower() would turn it into kate@
        email("kate@new.test")
        email("bob@new.test", requester="u_admin")
        email("bob@new.test", user="u_alice")
        check()
        self.assertEqual(len(human("/pending")["pending"]), 7)
        check(action="new_action", args={"amount": 1})  # an action nobody listed is bound to all its arguments
        check(action="new_action", args={"amount": 2})
        self.assertEqual(len(human("/pending")["pending"]), 9)

    def test_variants_of_one_request_reach_the_human_once(self):
        junk = [{"user_id": "u_alice", "x": str(i)} for i in range(6)] + [{}, {"email": "a@evil.test"}]
        shown = hijacked("reset_password", junk, "please reset my password")
        self.assertEqual([r["args_summary"] for r in shown], [{}])  # one request, and none of the agent's own text
        app.REQ.clear()
        cases = [{"email": e} for e in ("al@new.test", "AL@new.test", "al@NEW.test", "Al@New.Test")]
        self.assertEqual(len(hijacked("update_email", cases, "change my email to al@new.test")), 1)
        app.REQ.clear()
        names = [{"user_id": u} for u in ("u_bob", "U_BOB", " u_bob", "u_bob\u00a0")]
        self.assertEqual(len(hijacked("reset_password", names, "reset u_bob", "u_admin", "admin")), 1)

    def test_approver_sees_context_without_raw_values(self):
        check("send it to alice.smith@evil.test, token sk-steel-canary-0123456789", action="update_email",
              args={"user_id": "u_bob", "email": "alice.smith@evil.test", "password": "hunter2"})
        r = human("/pending")["pending"][0]
        self.assertEqual((r["requester"], r["action"], r["user_id"], r["expires_in_seconds"]),
                         ("u_bob", "update_email", "u_bob", 600))
        self.assertEqual(r["args_summary"], {"email": "a***@evil.test"})
        for raw in ("alice.smith", "0123456789", "hunter2"):
            self.assertNotIn(raw, str(r) + str(app.REQ))

    def test_a_repeated_request_is_logged_again(self):
        check()
        with mock.patch.object(app.audit, "emit") as emit, mock.patch("time.time", return_value=1e9 + 1):
            app.handle(SimpleNamespace(path="/check", method="POST", headers={"X-Service-Token": "svc"}, client="t",
                                       body={"action": "reset_password", "user_id": "u_bob", "requester": "u_bob",
                                             "args": ARGS}))
        self.assertEqual(emit.call_args[0][1:3], ("approval_still_pending", "deny"))

    def test_approver_is_told_when_identity_was_not_checked(self):
        check()
        self.assertNotIn("identity", human("/pending")["pending"][0])
        with mock.patch.dict(os.environ, {"DISABLE_LAYERS": "auth"}):
            self.assertIn("NOT VERIFIED", human("/pending")["pending"][0]["identity"])


if __name__ == "__main__":
    unittest.main()
