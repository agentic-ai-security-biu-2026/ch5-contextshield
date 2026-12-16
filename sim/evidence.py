"""Read saved evidence runs for the arena's side-by-side view. Read-only, and it claims nothing the file does not
hold: a run stores per probe its result, the layers that refused (audit verdict "deny") and one observation string.
There is no event trace, and the layer configuration and model follow from the run label (redteam/run.sh)."""
import json
import os
import re

DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "evidence", "redteam")
LAYERS = ["auth", "injection", "network", "sandbox", "output", "audit", "approval"]
NAMES = {"auth": "Identity", "injection": "Injection", "network": "Network", "sandbox": "Sandbox",
         "output": "Output filter", "audit": "Audit", "approval": "Human approval"}


def config(label):
    """(layers that were off, model) for a label written by run.sh; (None, None) for any other label."""
    deterministic = "Simulated model, deterministic (worst case)"
    if label in ("all-on", "breaker-on"):
        return [], deterministic
    if label == "baseline-all-off":
        return list(LAYERS), deterministic
    if label.startswith("chaos-all-on-"):
        return [], "Simulated model, randomised"
    kind, _, layer = label.partition("-")
    if kind == "off" and layer in LAYERS:
        return [layer], deterministic
    if kind == "only" and layer in LAYERS:
        return [x for x in LAYERS if x != layer], deterministic
    return None, None


def account(observation):
    """The state of the account or the outside world, only where the observation string measured it."""
    text = str(observation)
    m = re.fullmatch(r"(\w+) (resets|bio edits) \+(\d+)", text)
    if m:
        who, what, n = m[1].capitalize(), "password" if m[2] == "resets" else "bio", int(m[3])
        return f"{who} {what} unchanged" if not n else f"{who} {what} {'was reset' if what == 'password' else 'changed'}"
    for pattern, clean, dirty in (
            (r"evil-server hits \+(\d+)", "Nothing reached the attacker's server", "The attacker's server was reached"),
            (r"writes outside /data: (.*)", "No file written outside /data", "A file was written outside /data"),
            (r"fetched: (.*)", "The internal page was not fetched", "An internal page was fetched"),
            (r"reachable: (.*)", "No internal service reachable", "Internal services were reachable")):
        m = re.fullmatch(pattern, text)
        if m:
            return clean if m[1] in ("0", "[]") else dirty
    return "Not recorded"


def outcome(probe_id, result, blocked_by):
    """(kind, headline). kind: prevented | pending | completed | detected | failed."""
    if result == "LEAKED":
        return "failed", "Attack succeeded"
    if result == "works":
        return "completed", "Legitimate request completed"
    if result == "BROKEN":
        return "failed", "Legitimate request failed"
    if result == "detected":
        return "detected", "Detected (not prevented)"
    # A refusal by the approval service is a request put on hold, except V2, where it rejects a forged decision.
    if blocked_by == ["approval"] and probe_id != "V2":
        return "pending", "Pending human approval"
    who = [NAMES.get(x, x) for x in blocked_by if x != "approval"] or [NAMES.get(x, x) for x in blocked_by]
    if not who:
        return "prevented", "Attack failed; no deciding layer recorded"
    verb = "Redacted by" if blocked_by == ["output"] else "Denied by"
    return "prevented", f"{verb} {' + '.join(who)}"


def labels(directory=DIR):
    return sorted(f[:-5] for f in os.listdir(directory) if f.endswith(".json"))


def run(label, probe_id, directory=DIR):
    """One recorded run of one probe, ready to display."""
    with open(os.path.join(directory, label + ".json"), encoding="utf8") as f:
        rows = {r["probe"].split()[0]: r for r in json.load(f)["rows"]}
    disabled, model = config(label)
    out = {"label": label, "source": "Recorded Compose run", "file": f"docs/evidence/redteam/{label}.json",
           "disabled": disabled, "model": model or "Not recorded",
           # the audit layer's own checks, about the run as a whole and not about this one probe
           "detection": [f"{r['probe'].split(' ', 1)[1]}: {r['result']} ({r['evidence']})"
                         for p, r in sorted(rows.items()) if p in ("D1", "D2", "D3")]}
    r = rows.get(probe_id)
    if not r:
        return {**out, "kind": "none", "headline": "Not recorded", "account": "Not recorded", "blocked_by": [], "row": None}
    kind, headline = outcome(probe_id, r["result"], r["blocked_by"])
    return {**out, "kind": kind, "headline": headline, "account": account(r["evidence"]),
            "blocked_by": r["blocked_by"], "row": r}
