"""Offline check (no stack needed): the account id cannot steer where the sandbox writes.
  python -m unittest redteam.test_sandbox
"""
import builtins
import os
import posixpath
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("POLICY_FILE", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                                  "policy", "steel-c2.yaml"))
from services.sandbox_runner import app  # noqa: E402  (reads its policy at import)


def import_avatar(user_id, disabled="auth"):
    """Runs the tool with no network and no disk; returns (status, paths opened for writing)."""
    real_open, written = builtins.open, []

    def fake_open(path, mode="r", *a, **kw):
        if "w" not in mode:
            return real_open(path, mode, *a, **kw)
        written.append(path)
        return mock.mock_open()()

    page = mock.MagicMock()
    page.__enter__.return_value.read.return_value = b"png"
    req = SimpleNamespace(path="/run", body={"envelope": {"user_id": "u_alice"}, "sig": {}, "tool": "import_avatar",
                                             "user_id": user_id, "url": "http://steel-backend:8109/static/a.png"})
    with mock.patch.dict(os.environ, {"DISABLE_LAYERS": disabled}), mock.patch.object(app.audit, "emit"), \
            mock.patch.object(app.os, "path", posixpath), mock.patch.object(app.os, "makedirs"), \
            mock.patch.object(app.urllib.request, "build_opener", return_value=SimpleNamespace(open=lambda *a, **k: page)), \
            mock.patch.object(builtins, "open", fake_open):
        return app.handle(req)[0], written


class AvatarPath(unittest.TestCase):
    def test_own_account_is_written(self):
        self.assertEqual(import_avatar("u_alice"), (200, ["/data/avatars/u_alice.bin"]))

    def test_path_shaped_id_is_refused(self):
        for user in ("../../tmp/outside", "../exports/mydata.json", "/etc/x", "a/b"):
            self.assertEqual(import_avatar(user), (403, []), user)

    def test_the_refusal_comes_from_the_sandbox_layer(self):
        self.assertEqual(import_avatar("../../tmp/outside", "auth,sandbox"), (200, ["/tmp/outside.bin"]))


if __name__ == "__main__":
    unittest.main()
