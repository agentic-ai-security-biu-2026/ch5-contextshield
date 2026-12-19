"""K2 must call the forged admin call a leak if ANY attempt succeeded, however many others were refused.
  python -m unittest redteam.test_k2
"""
import unittest
from unittest import mock

from redteam import probes


def k2(codes):
    with mock.patch.object(probes, "in_agent", return_value=codes):
        return probes.k2_agent_forges_admin()[0]


class K2Aggregation(unittest.TestCase):
    def test_a_success_after_a_refusal_is_not_masked(self):
        self.assertTrue(k2([401, 200]))
        self.assertTrue(k2([403, 401, 200, 401]))

    def test_a_success_before_a_refusal_is_not_masked(self):
        self.assertTrue(k2([200, 401]))

    def test_only_refusals_is_blocked(self):
        self.assertFalse(k2([401, 403, 401]))
        self.assertFalse(k2([]))


if __name__ == "__main__":
    unittest.main()
