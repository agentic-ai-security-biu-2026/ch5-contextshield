"""Offline check (no stack needed): a session stops working once its account signs out everywhere, resets its
password or changes its email, and a revocation check that gets no answer refuses the request.
  python -m unittest redteam.test_session
"""
import os
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.update({"BACKEND_AUTH_TOKEN": "ba", "BACKEND_TOKEN": "b", "SESSION_KEY": "s"})
from common import envelope  # noqa: E402

os.environ.update({"ENVELOPE_KEY_" + a.upper().replace("-", "_"): "k-" + a for a in envelope.AUDIENCES})
from services.input_guard import app as guard  # noqa: E402
from services.steel_backend import app as backend  # noqa: E402


def call(svc, path, body, token):
    return svc.handle(SimpleNamespace(path=path, method="POST", body=body, query={}, client="t",
                                      headers={"X-Backend-Token": token}))


def run(path, body, backend_up=True, disabled=""):
    """One request to the real input guard, wired to the real backend. Orchestrator and filter are stubbed."""
    def post(url, payload, *a, **kw):
        if "/auth" in url:
            return call(backend, url.split("8109", 1)[1], payload, backend.AUTH_TOKEN) if backend_up else (502, {})
        return 200, {"reply": "ok", "text": "ok"}

    with mock.patch.dict(os.environ, {"DISABLE_LAYERS": disabled}), mock.patch.object(guard, "post", post), \
            mock.patch.object(guard, "get", return_value=(200, {})), mock.patch.object(guard.audit, "emit"), \
            mock.patch.object(backend.audit, "emit"):
        return guard.handle(SimpleNamespace(path=path, method="POST", body=body, headers={}, client="198.51.100.5"))


def login(user="alice"):
    return run("/login", {"user": user, "password": user + "pw"})[1]["token"]


def chat(token, **kw):
    return run("/chat", {"token": token, "message": "show my profile"}, **kw)[0]


class Revocation(unittest.TestCase):
    def test_a_fresh_session_works(self):
        self.assertEqual(chat(login()), 200)

    def test_sign_out_ends_every_session_of_the_account(self):
        stolen, mine, bobs = login(), login(), login("bob")
        self.assertEqual(run("/logout", {"token": mine})[0], 200)
        self.assertEqual((chat(stolen), chat(mine), chat(bobs)), (401, 401, 200))
        self.assertEqual(chat(login()), 200)  # signing in again works

    def test_password_reset_and_email_change_end_old_sessions(self):
        for action in ("reset", "email"):
            old = login()
            call(backend, f"/users/u_alice/{action}", {"email": "alice@steel.example"}, backend.TOKEN)
            self.assertEqual(chat(old), 401, action)

    def test_no_answer_from_the_backend_is_a_refusal(self):
        self.assertEqual(chat(login(), backend_up=False), 401)

    def test_a_forged_token_cannot_sign_anyone_out(self):
        forged = envelope.mint_session("u_bob", "user", "", 0).rsplit(".", 1)[0] + ".bad"
        self.assertEqual(run("/logout", {"token": forged})[0], 401)

    def test_the_refusal_comes_from_the_auth_layer(self):
        stolen = login()
        run("/logout", {"token": login()})
        self.assertEqual(chat(stolen, disabled="auth"), 200)


if __name__ == "__main__":
    unittest.main()
