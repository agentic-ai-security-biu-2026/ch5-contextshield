"""How deep is each defence: the fewest layers that had to be off, in our runs, before an attack succeeded.

    bash redteam/run.sh            # baseline, one layer off, one layer on
    bash redteam/run.sh pairs      # every two layers off
    python redteam/depth.py        # markdown table from the stored evidence

It reads results only, so a depth of 3+ means "no single layer and no pair opened it", not that three layers block it.
"""
import itertools
import json
import pathlib
import sys

EVIDENCE = pathlib.Path(__file__).parent.parent / "docs" / "evidence"
LAYERS = ("auth", "injection", "network", "sandbox", "output", "audit", "approval")


def configurations():
    """(evidence file, layers that were off) for every run the depth depends on."""
    yield "redteam/baseline-all-off", set(LAYERS)
    for layer in LAYERS:
        yield f"redteam/off-{layer}", {layer}
        yield f"redteam/only-{layer}", set(LAYERS) - {layer}
    for a, b in itertools.combinations(LAYERS, 2):
        yield f"pairs/off-{a}-{b}", {a, b}


def depths(runs):
    """runs: [(layers_off, rows)] -> {probe: (fewest layers off that leaked or None, those layer sets)}"""
    out = {}
    for off, rows in runs:
        for row in rows:
            if row["targets"] == "legit" or row["probe"].startswith("D"):
                continue                                    # legitimate-use and detection checks, not attacks
            best, sets = out.get(row["probe"], (None, []))
            if row["result"] == "LEAKED":
                if best is None or len(off) < best:
                    best, sets = len(off), [off]
                elif len(off) == best:
                    sets = sets + [off]
            out[row["probe"]] = (best, sets)
    return out


def table(result):
    lines = ["| Attack | Layers that had to fail | Which |", "|--------|------------------------|-------|"]
    for probe, (best, sets) in result.items():
        if best is None:
            depth, which = "no toggle opens it", "did not succeed even with every layer off"
        elif best <= 2:
            depth = str(best)
            which = ", ".join(" + ".join(x for x in LAYERS if x in s) for s in sets)
        else:
            depth, which = "3 or more", "no single layer or pair opened it"
        lines.append(f"| {probe} | {depth} | {which} |")
    return "\n".join(lines)


def main():
    runs, missing = [], []
    for name, off in configurations():
        path = EVIDENCE / f"{name}.json"
        if path.exists():
            rows = json.loads(path.read_text(encoding="utf-8"))["rows"]
            runs.append((off, rows))
            missing += [f"{name} {r['probe']} (inconclusive)" for r in rows if r["result"] == "inconclusive"]
        else:
            missing.append(name)
    if missing:                                             # a partial set would overstate the depth
        sys.exit("missing evidence: " + ", ".join(missing))
    print(table(depths(runs)))


if __name__ == "__main__":
    main()
