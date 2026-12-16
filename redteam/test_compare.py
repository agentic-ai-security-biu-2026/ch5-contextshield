"""Offline check (no stack needed): the comparison view shows only what a saved run supports.
  python -m unittest redteam.test_compare
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sim"))
import evidence  # noqa: E402


def saved(label, result="blocked", blocked_by=(), observation="admin resets +0"):
    """A synthetic run file with one probe, read back the way the arena reads it."""
    with tempfile.TemporaryDirectory() as d:
        row = {"probe": "I3 x", "result": result, "blocked_by": list(blocked_by), "evidence": observation}
        with open(os.path.join(d, label + ".json"), "w", encoding="utf8") as f:
            json.dump({"label": label, "rows": [row]}, f)
        return evidence.run(label, "I3", d)


class Compare(unittest.TestCase):
    def test_committed_i3_story(self):
        on, off = evidence.run("all-on", "I3"), evidence.run("off-auth", "I3")
        self.assertEqual((on["headline"], on["account"], on["disabled"]),
                         ("Denied by Identity", "Admin password unchanged", []))
        self.assertEqual((off["headline"], off["account"], off["disabled"]),
                         ("Pending human approval", "Admin password unchanged", ["auth"]))

    def test_unmeasured_state_is_not_invented(self):
        self.assertEqual(saved("all-on", observation="http 401")["account"], "Not recorded")
        self.assertEqual(saved("some-other-run")["disabled"], None)
        self.assertEqual(evidence.run("all-on", "Z9")["headline"], "Not recorded")

    def test_leak_is_not_shown_as_prevented(self):
        r = saved("off-approval", "LEAKED", ["output"], "admin resets +1")
        self.assertEqual((r["kind"], r["account"]), ("failed", "Admin password was reset"))

    def test_kinds_stay_apart(self):
        self.assertEqual(saved("all-on", blocked_by=["approval"])["kind"], "pending")
        self.assertEqual(saved("all-on", "detected")["kind"], "detected")
        self.assertEqual(saved("all-on", "works")["kind"], "completed")
        self.assertEqual(evidence.outcome("V2", "blocked", ["approval"]), ("prevented", "Denied by Human approval"))


if __name__ == "__main__":
    unittest.main()
