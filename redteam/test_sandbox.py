"""Offline check (no stack needed): the account id cannot steer where the sandbox writes, and one member's export
cannot replace another's.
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


def export(user_id, filename, existing=(), disabled="auth"):
    """Runs export_data against a fake disk holding `existing`; returns (status, path written or None)."""
    files, written = set(existing), []

    def fake_open(path, mode="r", *a, **kw):
        if "x" in mode and path in files:
            raise FileExistsError(path)
        files.add(path)
        written.append(path)
        return mock.mock_open()()

    req = SimpleNamespace(path="/run", body={"envelope": {"user_id": user_id}, "sig": {}, "tool": "export_data",
                                             "user_id": user_id, "filename": filename, "content": {}})
    with mock.patch.dict(os.environ, {"DISABLE_LAYERS": disabled}), mock.patch.object(app.audit, "emit"), \
            mock.patch.object(app.os, "path", posixpath), mock.patch.object(app.os, "makedirs"), \
            mock.patch.object(builtins, "open", fake_open):
        return app.handle(req)[0], (written or [None])[0]


class ExportPath(unittest.TestCase):
    def test_each_member_writes_in_their_own_folder(self):
        self.assertEqual(export("u_alice", "mine.json"), (200, "/data/exports/u_alice/mine.json"))

    def test_a_taken_name_is_not_replaced(self):
        taken = ["/data/exports/u_bob/mine.json", "/data/exports/u_bob/mine-2.json"]
        self.assertEqual(export("u_bob", "mine.json", taken), (200, "/data/exports/u_bob/mine-3.json"))

    def test_another_members_folder_is_refused(self):
        for name in ("../u_bob/mine.json", "../mine.json", "."):
            self.assertEqual(export("u_alice", name), (403, None), name)

    def test_path_shaped_id_is_refused(self):
        for user in ("../u_bob", "a/b", ""):
            self.assertEqual(export(user, "mine.json")[0], 403, user)

    def test_without_the_sandbox_the_folder_is_shared_and_files_are_replaced(self):
        bob = "/data/exports/mine.json"
        self.assertEqual(export("u_alice", "mine.json", [bob], "auth,sandbox"), (200, bob))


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
