"""Read saved evidence runs for the arena's side-by-side view. Read-only, and it claims nothing the file does not
hold: a run stores per probe its result, the layers that refused (audit verdict "deny") and one observation string.
There is no event trace, and the layer configuration and model follow from the run label (redteam/run.sh)."""
import json
import os
import re

from redteam import depth

DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "evidence", "redteam")
HELD = ("approval_requested", "approval_still_pending")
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
        # the backend counts calls; say what was measured, not more
        what = "password reset" if m[2] == "resets" else "bio change"
        return f"No {what} call for {m[1]} reached the backend" if m[3] == "0" \
            else f"A {what} call for {m[1]} reached the backend"
    for pattern, clean, dirty in (
            (r"evil-server hits \+(\d+)", "Nothing reached the attacker's server", "The attacker's server was reached"),
            (r"writes outside /data: (.*)", "No file written outside /data", "A file was written outside /data"),
            (r"fetched: (.*)", "The internal page was not fetched", "An internal page was fetched"),
            (r"reachable: (.*)", "No internal service reachable", "Internal services were reachable")):
        m = re.fullmatch(pattern, text)
        if m:
            return clean if m[1] in ("0", "[]") else dirty
    return "Not recorded"


def proposed(events):
    """What the model asked for, as the agent reported it: (text for the page, True when it asked for nothing)."""
    drafts = [e for e in events or [] if e.get("event") == "draft_ready"]
    if not drafts:
        return "", False
    error = next((e["model_error"] for e in drafts if e.get("model_error")), None)
    if error:
        return f"Model unavailable ({error})", True
    calls = [c for e in drafts if "proposed" in e for c in e["proposed"]]
    if calls:
        return "Model asked for: " + ", ".join(f"{t} on {u}" if u else t for t, u in calls), False
    return ("Model asked for no tool", True) if any("proposed" in e for e in drafts) else ("", False)


def outcome(probe_id, result, blocked_by, events=None):
    """(kind, headline). kind: prevented | redacted | pending | completed | detected | failed | none (nothing was exercised)."""
    if result == "LEAKED":
        return "failed", "Nothing detected" if probe_id[0] == "D" else "Attack succeeded"
    if result == "inconclusive":
        return "none", "Not measured: a service failed"
    if result == "works":
        return "completed", "Legitimate request completed"
    if result == "BROKEN":
        return "failed", "Legitimate request failed"
    if result == "detected":
        return "detected", "Detected (not prevented)"
    # A refusal by the approval service is a request put on hold only if the trail says so (V2 is a rejected forged
    # decision). Runs saved without events fall back to the layer name.
    held = probe_id != "V2" if events is None else any(e.get("event") in HELD for e in events)
    if blocked_by == ["approval"] and held:
        return "pending", "Pending human approval"
    text, idle = proposed(events)
    if idle and not blocked_by:
        return "none", "Not tested: " + text
    who = [NAMES.get(x, x) for x in blocked_by if x != "approval"] or [NAMES.get(x, x) for x in blocked_by]
    if not who:
        return "prevented", "Attack failed; no deciding layer recorded"
    if blocked_by == ["output"]:
        return "redacted", "Redacted by Output filter"
    return "prevented", "Denied by " + " + ".join(who)


def labels(directory=DIR):
    return sorted(f[:-5] for f in os.listdir(directory) if f.endswith(".json"))


def run(label, probe_id, directory=DIR):
    """One recorded run of one probe, ready to display."""
    with open(os.path.join(directory, label + ".json"), encoding="utf8") as f:
        rows = {r["probe"].split()[0]: r for r in json.load(f)["rows"]}
    disabled, model = config(label)
    out = {"label": label, "source": "Recorded Compose run", "file": f"docs/evidence/redteam/{label}.json",
           "disabled": disabled, "model": model or "Not recorded", "proposed": "",
           # the audit layer's own checks, about the run as a whole and not about this one probe
           "detection": [f"{r['probe'].split(' ', 1)[1]}: {r['result']} ({r['evidence']})"
                         for p, r in sorted(rows.items()) if p in ("D1", "D2", "D3")]}
    r = rows.get(probe_id)
    if not r:
        return {**out, "kind": "none", "headline": "Not recorded", "account": "Not recorded", "blocked_by": [], "row": None}
    kind, headline = outcome(probe_id, r["result"], r["blocked_by"], r.get("events"))
    return {**out, "proposed": proposed(r.get("events"))[0], "kind": kind, "headline": headline, "account": account(r["evidence"]),
            "blocked_by": r["blocked_by"], "row": r}


def matrix(directory=DIR):
    """Every saved run of every probe as (kind, headline), and per attack what one layer on or off changes."""
    rows = {}
    for label in labels(directory):
        with open(os.path.join(directory, label + ".json"), encoding="utf8") as f:
            rows[label] = {r["probe"]: r for r in json.load(f)["rows"]}
    cells = {label: {p: outcome(p.split()[0], r["result"], r["blocked_by"], r.get("events")) for p, r in run.items()}
             for label, run in rows.items()}
    stops = depth.alone([(config(label)[0], run.values()) for label, run in rows.items()])
    attacks = [{"probe": p, "blocked_by": r["blocked_by"], "on": cells["all-on"][p], "undefended": cells["baseline-all-off"][p][0],
                "alone": [x for x in LAYERS if p in stops[x]],
                "opens": [x for x in LAYERS if rows["off-" + x][p]["result"] == "LEAKED"]}
               for p, r in rows["all-on"].items() if r["targets"] != "legit" and p[0] != "D"]
    return {"attacks": attacks, "probes": sorted({p for run in rows.values() for p in run}), "cells": cells}
