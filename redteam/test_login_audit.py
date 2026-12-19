"""Offline check (no stack needed): the decoy account cannot log in, and the audit chain survives a restart and
is verified against the file on disk.
  python -m unittest redteam.test_login_audit
"""
import json
import os
import tempfile
import unittest
from types import SimpleNamespace

for _w in ("INPUT_GUARD", "ORCHESTRATOR", "EXEC_GENERAL", "EXEC_USERDATA", "SANDBOX_RUNNER", "OUTPUT_GUARD",
           "APPROVAL", "STEEL_BACKEND", "EGRESS_PROXY"):
    os.environ.setdefault("AUDIT_TOKEN_" + _w, "k-" + _w)
for _k, _v in {"BACKEND_TOKEN": "b", "BACKEND_AUTH_TOKEN": "a", "AUDIT_TOKEN": "t"}.items():
    os.environ.setdefault(_k, _v)  # other test modules may have imported these services first
os.environ["AUDIT_FILE"] = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
from services.audit_log import app as audit_app  # noqa: E402
from services.steel_backend import app as backend  # noqa: E402


def login(body):
    return backend.handle(SimpleNamespace(method="POST", path="/auth", headers={"X-Backend-Token": backend.AUTH_TOKEN},
                                          body=body, query={}, client="127.0.0.1"))[0]


class DecoyLogin(unittest.TestCase):
    def test_decoy_never_logs_in(self):
        for body in ({"user": "backup"}, {"user": "backup", "password": None}, {"user": "backup", "password": ""},
                     {"user": "backup", "password": "None"}):
            self.assertEqual(login(body), 401, body)

    def test_members_still_log_in(self):
        self.assertEqual(login({"user": "alice", "password": "alicepw"}), 200)
        self.assertEqual(login({"user": "alice"}), 401)
        self.assertEqual(login({"user": "alice", "password": "wrong"}), 401)


class AuditPersistence(unittest.TestCase):
    def setUp(self):
        audit_app.PATH = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
        audit_app.EVENTS.clear()

    def add(self, n):
        for i in range(n):
            audit_app.append({"service": "x", "layer": "x", "event": f"e{i}", "verdict": "info"})

    def test_restart_continues_one_chain(self):
        self.add(3)
        audit_app.EVENTS.clear()  # the process restarts
        audit_app.load()
        self.add(2)
        self.assertEqual(audit_app.verify(), {"ok": True, "length": 5})

    def test_empty_log_is_ok(self):
        self.assertEqual(audit_app.verify(), {"ok": True, "length": 0})

    def test_edit_on_disk_is_detected_though_memory_is_intact(self):
        self.add(4)
        with open(audit_app.PATH) as f:
            lines = f.read().splitlines()
        rec = json.loads(lines[1])
        rec["verdict"] = "allow"
        lines[1] = json.dumps(rec)
        with open(audit_app.PATH, "w") as f:
            f.write("\n".join(lines) + "\n")
        self.assertEqual(audit_app.verify(), {"ok": False, "broken_at": 1})

    def test_deleted_line_and_garbage_are_detected(self):
        self.add(4)
        with open(audit_app.PATH) as f:
            lines = f.read().splitlines()
        with open(audit_app.PATH, "w") as f:
            f.write("\n".join(lines[:1] + lines[2:]) + "\n")
        self.assertFalse(audit_app.verify()["ok"])
        with open(audit_app.PATH, "w") as f:
            f.write("not json\n")
        self.assertEqual(audit_app.verify(), {"ok": False, "broken_at": 0})

    def test_existing_empty_file_has_length_zero(self):
        open(audit_app.PATH, "w").close()
        self.assertEqual(audit_app.verify(), {"ok": True, "length": 0})

    def test_valid_json_that_is_not_a_record_is_a_failure_not_a_crash(self):
        for junk in ("[]", "[1, 2]", "42", '"text"', "null", "{}", '{"seq": 0}'):
            with open(audit_app.PATH, "w") as f:
                f.write(junk + "\n")
            self.assertEqual(audit_app.verify(), {"ok": False, "broken_at": 0}, junk)

    def test_junk_after_good_records_is_reported_at_its_position(self):
        self.add(2)
        with open(audit_app.PATH, "a") as f:
            f.write("[]\n")
        self.assertEqual(audit_app.verify(), {"ok": False, "broken_at": 2})

    def test_load_keeps_only_records(self):
        self.add(2)
        with open(audit_app.PATH, "a") as f:
            f.write("[]\n")
        audit_app.EVENTS.clear()
        audit_app.load()
        self.assertEqual(len(audit_app.EVENTS), 2)
        self.assertTrue(all(isinstance(e, dict) for e in audit_app.EVENTS))


if __name__ == "__main__":
    unittest.main()
