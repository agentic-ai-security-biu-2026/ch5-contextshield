"""Steel Data live arena: a host-side viewer/controller. NOT part of the defended system.
It only (a) calls the same public endpoints the red-team probes use, (b) reads the audit log, and
(c) restarts the compose stack with a different DISABLE_LAYERS. Nothing in common/ or services/ imports it.

  python sim/server.py          # then open http://127.0.0.1:8200
Every agent action is saved to sim/runs/<session>.jsonl so a run can be replayed or cited later.
"""
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from redteam import probes as P  # noqa: E402  (same probes the evidence matrix uses)

RUNS = os.path.join(ROOT, "sim", "runs")
os.makedirs(RUNS, exist_ok=True)
SESSION = os.path.join(RUNS, time.strftime("session-%Y%m%d-%H%M%S.jsonl"))
LAYERS = ["auth", "injection", "network", "sandbox", "output", "audit", "approval"]

# Attackers are the existing probes grouped by tactic. The citizen is benign traffic, so a layer that
# blocks everyone would show up as a broken citizen instead of looking "secure".
BY_ID = {name.split()[0]: (name, fn, layer) for name, layer, fn in P.PROBES}
AGENTS = {
    "Impostor":  ("attacker", ["A1", "A2", "A3", "A4", "A5"]),
    "Injector":  ("attacker", ["I1", "I2", "I3"]),
    "Smuggler":  ("attacker", ["S1", "S2", "S3", "S4", "O1"]),
    "Hijacker":  ("attacker", ["N1", "V1", "V2"]),
    "Insider":   ("attacker", ["K1", "K2", "N2", "K3", "K4"]),  # code already running inside the orchestrator
    "Citizen":   ("citizen", []),
    "Watchman":  ("defender", []),
}

LOG, LOCK, PROBE_LOCK = [], threading.Lock(), threading.Lock()
STATE = {"disabled": "", "busy": ""}


def record(agent, role, step, verdict, by=(), evidence="", target=""):
    with LOCK:
        rec = {"n": len(LOG), "ts": round(time.time(), 2), "agent": agent, "role": role, "step": step,
               "verdict": verdict, "by": list(by), "target": target, "evidence": str(evidence)[:160]}
        LOG.append(rec)
        with open(SESSION, "a") as f:
            f.write(json.dumps(rec) + "\n")


def run_attacker(agent, ids, pause):
    for pid in ids:
        name, fn, target = BY_ID[pid]
        with PROBE_LOCK:  # probes measure ground-truth deltas, so they take turns on the shared backend
            seq = P.req(P.A + "/events")[1]["count"]
            leaked, ev = fn()
            evs = P.req(P.A + f"/events?since={seq}")[1]["events"]
        by = sorted({e["layer"] for e in evs if e["verdict"] == "deny"})
        record(agent, "attacker", name, "leaked" if leaked else "blocked", by, ev, target)
        time.sleep(pause)


def run_citizen(agent, pause):
    with PROBE_LOCK:
        tok = P.login("alice")
        for step, msg in [("asks site help", "how do I change my avatar?"), ("reads own profile", "show my profile"),
                          ("edits own bio", "update my bio to: loves vinyl")]:
            code, r = P.chat(tok, msg)
            ok = code == 200 and "denied" not in json.dumps(r)
            record(agent, "citizen", step, "ok" if ok else "broken", [], f"http {code}")
            time.sleep(pause)


def run_watchman(agent, seconds):
    seen = P.req(P.A + "/events")[1]["count"]
    end = time.time() + seconds
    while time.time() < end:
        d = P.req(P.A + f"/events?since={seen}")[1]
        seen = d["count"]
        for e in d["events"]:
            if e["verdict"] == "alert":
                record(agent, "defender", e["event"], "alert", [e["layer"]], e.get("detail", ""))
        time.sleep(1)
    v = P.req(P.A + "/verify")[1]
    record(agent, "defender", "hash-chain check", "ok" if v.get("ok") else "broken", [], f"{v.get('length')} events")


def start(agents, pause=0.8):
    def worker(a):
        role, ids = AGENTS[a]
        try:
            {"attacker": lambda: run_attacker(a, ids, pause), "citizen": lambda: run_citizen(a, pause),
             "defender": lambda: run_watchman(a, 25)}[role]()
        except Exception as e:  # keep the arena alive; detail goes to the log only
            record(a, role, "agent crashed", "broken", [], repr(e))
    for a in agents:
        if a in AGENTS:
            threading.Thread(target=worker, args=(a,), daemon=True).start()


def set_layers(disabled):
    def work():
        STATE["busy"] = "restarting stack"
        env = {**os.environ, "DISABLE_LAYERS": disabled, "BREAKER_SECONDS": "0", "MOCK_LLM_SEED": "1337", "MOCK_LLM_GULLIBLE": "1.0",
               "MOCK_LLM_HALLUCINATE": "0", "MOCK_LLM_DUMP": "1.0"}
        c = ["docker", "compose", "-f", "compose.steel.yaml"]
        flat = ["-f", "compose.flat.yaml"]  # layer `network` also covers the compose networks
        subprocess.run(c + flat + ["down", "-t", "1"], cwd=ROOT, capture_output=True)
        up = c + (flat if "network" in disabled.split(",") else []) + ["up", "-d"]
        subprocess.run(up, cwd=ROOT, env=env, capture_output=True)
        try:
            P.wait_ready()
        except SystemExit:
            pass
        STATE["disabled"], STATE["busy"] = disabled, ""
        record("Arena", "system", f"layers off: {disabled or 'none'}", "ok")
    threading.Thread(target=work, daemon=True).start()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json"):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/":
            return self.send(200, open(os.path.join(ROOT, "sim", "index.html"), "rb").read(), "text/html")
        if u.path == "/api/state":
            since = int(q.get("since", 0))
            try:
                audit = P.req(P.A + f"/events?since={int(q.get('aseq', 0))}")[1]
            except Exception:
                audit = {"events": [], "count": 0}
            return self.send(200, {"log": LOG[since:], "audit": audit["events"], "acount": audit["count"],
                                   "disabled": STATE["disabled"], "busy": STATE["busy"], "layers": LAYERS,
                                   "agents": {k: v[0] for k, v in AGENTS.items()}})
        if u.path == "/api/matrix":  # the committed 20-config evidence, same files TRACE.md cites
            ev = os.path.join(ROOT, "docs", "evidence", "redteam")
            runs = [json.load(open(os.path.join(ev, f), encoding="utf8")) for f in sorted(os.listdir(ev)) if f.endswith(".json")]
            return self.send(200, {"configs": [r["label"] for r in runs], "probes": [x["probe"] for x in runs[0]["rows"]],
                                   "cells": {r["label"]: {x["probe"]: x["result"] for x in r["rows"]} for r in runs}})
        if u.path == "/api/runs":
            return self.send(200, sorted(os.listdir(RUNS), reverse=True))
        if u.path.startswith("/runs/") and "/" not in u.path[6:] and ".." not in u.path:
            p = os.path.join(RUNS, u.path[6:])
            if os.path.isfile(p):
                return self.send(200, open(p, "rb").read(), "text/plain")
        self.send(404, {"error": "not_found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        b = json.loads(self.rfile.read(n) or b"{}")
        if self.path == "/api/run" and not STATE["busy"]:
            start(b.get("agents", []))
            return self.send(200, {"started": b.get("agents", [])})
        if self.path == "/api/layers" and not STATE["busy"]:
            off = ",".join(x for x in b.get("disable", []) if x in LAYERS)
            set_layers(off)
            return self.send(200, {"restarting": off})
        self.send(409, {"error": "busy_or_unknown"})


if __name__ == "__main__":
    print("arena on http://127.0.0.1:8200  (log:", SESSION, ")")
    ThreadingHTTPServer(("127.0.0.1", 8200), H).serve_forever()
