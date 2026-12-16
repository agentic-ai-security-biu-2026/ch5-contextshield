"""Offline check (no stack needed): one envelope allows one state change per service, any number of reads.
  python -m unittest redteam.test_envelope
"""
import os
import unittest
from unittest import mock

from common import envelope

os.environ.update({"ENVELOPE_KEY_" + a.upper().replace("-", "_"): "k-" + a for a in envelope.AUDIENCES})


def uses(tool, n=2):
    env, _ = envelope.sign({"user_id": "u_alice"})
    with mock.patch.object(envelope.audit, "emit"):
        return [envelope.one_change(env, tool) for _ in range(n)]


class OneChange(unittest.TestCase):
    def test_second_change_refused(self):
        self.assertEqual(uses("update_profile"), [True, False])

    def test_reads_unaffected(self):
        self.assertEqual(uses("get_profile", 3), [True] * 3)

    def test_layer_off_allows_both(self):
        with mock.patch.dict(os.environ, {"DISABLE_LAYERS": "auth"}):
            self.assertEqual(uses("export_data"), [True, True])


if __name__ == "__main__":
    unittest.main()
