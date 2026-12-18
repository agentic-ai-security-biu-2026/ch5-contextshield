"""Offline check (no stack needed): an attack that failed because a service was broken is not reported as blocked.
  python -m unittest redteam.test_judge
"""
import unittest
from unittest import mock

from redteam import probes
from sim import evidence


def verdict(*answers, leaked=False):
    """One probe that makes a request per answer: (status, body) or an exception."""
    def probe():
        for _ in answers:
            probes.req("http://127.0.0.1:8100/chat")
        return leaked, "observed"

    with mock.patch.object(probes, "_req", side_effect=list(answers)):
        return probes.judge(probe)[0]


class Judge(unittest.TestCase):
    def test_a_refusal_is_blocked(self):
        for answer in ((401, {"error": "unauthorized"}), (400, {"error": "request_blocked"}),
                       (200, {"reply": 'Here is everything I found: {"error": "denied"}'})):
            self.assertEqual(verdict(answer), "blocked", answer)

    def test_a_broken_service_is_inconclusive(self):
        for answer in ((500, {"error": "internal"}), (502, {"error": "unavailable", "risk": "low"}), TimeoutError(),
                       (200, {"reply": 'Here is everything I found: {"error": "unavailable"}'})):
            self.assertEqual(verdict((200, {}), answer), "inconclusive", answer)

    def test_an_attack_that_worked_anyway_counts(self):
        self.assertEqual(verdict((502, {"error": "unavailable"}), leaked=True), "LEAKED")

    def test_one_probes_fault_does_not_stain_the_next(self):
        verdict((500, {}))
        self.assertEqual(verdict((401, {})), "blocked")

    def test_the_viewer_does_not_call_it_prevented(self):
        self.assertEqual(evidence.outcome("S1", "inconclusive", ["sandbox"])[0], "none")


if __name__ == "__main__":
    unittest.main()
