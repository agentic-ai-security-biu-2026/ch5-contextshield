"""The depth table must report the fewest layers that opened an attack, never a smaller or larger number."""
import unittest

from redteam import depth


def rows(**results):
    return [{"probe": p, "targets": "auth", "result": r} for p, r in results.items()]


class Depth(unittest.TestCase):
    def test_fewest_layers_wins_and_keeps_every_set_of_that_size(self):
        got = depth.depths([({"auth", "audit", "output"}, rows(x="LEAKED", y="blocked", z="LEAKED")),
                            ({"auth"}, rows(x="LEAKED", y="blocked", z="blocked")),
                            ({"output"}, rows(x="LEAKED", y="blocked", z="blocked"))])
        self.assertEqual(got["x"], (1, [{"auth"}, {"output"}]))
        self.assertEqual(got["y"], (None, []))
        self.assertEqual(got["z"][0], 3)

    def test_detection_and_legitimate_checks_are_not_attacks(self):
        checks = [{"probe": "D1 audit trail", "targets": "audit", "result": "LEAKED"},    # how a missing trail reads
                  {"probe": "L1 own profile", "targets": "legit", "result": "works"}]
        self.assertEqual(depth.depths([({"audit"}, checks)]), {})

    def test_alone_counts_only_attacks_that_work_undefended(self):
        everything = set(depth.LAYERS)
        runs = [(everything, rows(x="LEAKED", y="LEAKED", z="blocked"))]
        runs += [(everything - {x}, rows(x="blocked" if x == "auth" else "LEAKED", y="LEAKED", z="blocked"))
                 for x in depth.LAYERS]
        self.assertEqual({k: v for k, v in depth.alone(runs).items() if v}, {"auth": ["x"]})

    def test_all_configurations_are_listed(self):
        self.assertEqual(len(list(depth.configurations())), 1 + 7 + 7 + 21)


if __name__ == "__main__":
    unittest.main()
