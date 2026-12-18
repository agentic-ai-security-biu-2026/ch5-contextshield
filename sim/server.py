"""Steel Data live arena: a host-side viewer/controller. NOT part of the defended system.
It only (a) calls the same public endpoints the red-team probes use, (b) reads the audit log and the lab's
ground-truth endpoints, (c) approves a pending action when the person at the screen clicks Approve, and
(d) restarts the compose stack with different layers or model. Nothing in common/ or services/ imports it.

  python sim/server.py          # then open http://127.0.0.1:8200
Every message and attack is saved to sim/runs/<session>.jsonl so a run can be cited later.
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
sys.path.insert(0, os.path.join(ROOT, "sim"))
from redteam import probes as P  # noqa: E402  (same probes the evidence matrix uses)
import evidence  # noqa: E402
import story  # noqa: E402

PORT = int(os.environ.get("ARENA_PORT") or P.host_port(8200))
RUNS = os.path.join(ROOT, "sim", "runs")
os.makedirs(RUNS, exist_ok=True)
SESSION = os.path.join(RUNS, time.strftime("session-%Y%m%d-%H%M%S.jsonl"))
LAYERS = ["auth", "injection", "network", "sandbox", "output", "audit", "approval"]
MOCK_URL, REAL_URL = "http://mock-llm:8110", "http://llm-gateway:8120"
PROBES = {name.split()[0]: (name, layer, fn) for name, layer, fn in P.PROBES}

LOCK = threading.Lock()  # one message or attack at a time: ground truth is read as before/after differences
STATE = {"busy": "", "error": ""}
TOKENS = {}  # user -> session token, issued from the home network
STACK = {"at": 0.0, "up": False, "arena": False, "disabled": [], "model": "mock"}
PROGRESS = {}  # the last settings change, step by step, for the loading panel


def save(rec):
    with open(SESSION, "a", encoding="utf8") as f:
        f.write(json.dumps({"ts": round(time.time(), 2), **rec}) + "\n")


def stack_state():
    """What the running containers are really configured with, not what the page last asked for."""
    if time.time() - STACK["at"] < 3:
        return STACK
    info = containers()
    envs = {svc: c["env"] for svc, c in info.items()}
    arena = info.get("input-guard", {}).get("arena", False)
    settings = read_settings() if arena else {}
    off = envs.get("input-guard", {}).get("DISABLE_LAYERS", "")
    disabled = set(LAYERS) if off == "all" else {x for x in off.split(",") if x}
    disabled |= set(settings.get("disabled", []))
    if info.get("input-guard", {}).get("flat"):
        disabled.add("network")  # the topology is the truth for the network layer
    model = settings.get("model") or ("real" if envs.get("orchestrator", {}).get("LLM_BASE_URL") == REAL_URL else "mock")
    STACK.update(at=time.time(), up="input-guard" in info and "orchestrator" in info, arena=arena, info=info,
                 disabled=[x for x in LAYERS if x in disabled], model=model)
    return STACK


def containers():
    """Running compose services -> env, whether the arena settings are mounted, whether they sit on a flat network."""
    try:  # docker ps with the compose label: same answer as `docker compose ps`, without starting compose
        ids = subprocess.run(["docker", "ps", "-q", "--filter", "label=com.docker.compose.project=" + PROJECT],
                             capture_output=True, text=True).stdout.split()
    except OSError:  # no Docker on this machine: saved runs can still be compared
        return {}
    if not ids:
        return {}
    r = subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True)
    out = {}
    for c in json.loads(r.stdout or "[]"):
        if not c["State"]["Running"]:
            continue
        svc = c["Config"]["Labels"].get("com.docker.compose.service")
        mount = next((m["Source"] for m in c.get("Mounts", []) if m.get("Destination") == "/run/steel"), "")
        nets = c["NetworkSettings"]["Networks"]
        out[svc] = {"id": c["Id"], "env": dict(x.split("=", 1) for x in c["Config"]["Env"]),
                    "arena": mount.replace("\\", "/").rstrip("/").endswith("runtime/arena"),
                    "flat": FLAT_NET in nets or any(n.endswith("_flat") for n in nets)}
    return out


# Live settings (common/layers.py): written here, mounted read-only into the services. Changing a layer or the
# model rewrites one file instead of recreating containers; only the network topology needs Docker.
ARENA_DIR = os.path.join(ROOT, "runtime", "arena")
PROJECT = os.environ.get("COMPOSE_PROJECT_NAME") or os.path.basename(ROOT).lower()
SETTINGS = os.path.join(ARENA_DIR, "stack.json")
FLAT_NET = "steel-arena-flat" + P.SLOT
FLAT_SUBNET = f"10.7{P.SLOT or 0}.21.0/24"   # next to compose.flat.yaml's .20, so both can exist
MATRIX_LOCK = os.path.join(ROOT, "runtime", "matrix.lock")   # written by redteam/run.sh and garak.sh while they own the stack


def matrix_running():
    """The evidence run's start time while it runs, else "". Older than 30 minutes means it died without cleaning up."""
    try:
        if time.time() - os.path.getmtime(MATRIX_LOCK) < 1800:
            with open(MATRIX_LOCK, encoding="utf-8") as f:
                return f.read().strip() or "?"
    except OSError:
        pass
    return ""


def read_settings():
    try:
        with open(SETTINGS, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def write_settings(disabled, model):
    os.makedirs(ARENA_DIR, exist_ok=True)
    rev = f"{time.time():.3f}"
    tmp = SETTINGS + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:   # whole file at once: a service never reads half of it
        json.dump({"rev": rev, "disabled": disabled, "model": model}, f)
    os.replace(tmp, SETTINGS)
    return rev


def set_flat(flat, info):
    """Join or leave one shared network, every container at once (layer `network`, the compose.flat.yaml effect)."""
    jobs = [(svc, c["id"]) for svc, c in info.items() if c["flat"] != flat]

    def go():
        verb = ["connect"] if flat else ["disconnect", "-f"]
        procs = [subprocess.Popen(["docker", "network", *verb, *(["--alias", svc] if flat else []), FLAT_NET, cid],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) for svc, cid in jobs]
        return [p.communicate()[1].decode().strip() for p in procs if p.wait()]

    errors = go()
    if flat and errors and all("not found" in e for e in errors):   # first use: the network does not exist yet
        subprocess.run(["docker", "network", "create", "--subnet", FLAT_SUBNET, FLAT_NET], capture_output=True, check=True)
        errors = go()
    errors = [e for e in errors if not (flat and "already exists" in e)]
    if errors:
        raise RuntimeError(errors[0][-200:])


# Published services: each reports the settings revision it reads (common/http.py /healthz).
CONFIRM = {"input-guard": 8100, "exec-userdata": 8104, "sandbox-runner": 8105, "audit-log": 8106,
           "approval": 8107, "steel-backend": 8109}


def confirm(rev, step, deadline=10):
    end, seen = time.time() + deadline, set()
    while time.time() < end:
        for svc, port in CONFIRM.items():
            if svc not in seen:
                try:
                    code, body = P.req(f"http://127.0.0.1:{P.host_port(port)}/healthz")
                    if code == 200 and body.get("rev") == rev:
                        seen.add(svc)
                except Exception:
                    pass
        step["detail"] = f"{len(seen)}/{len(CONFIRM)} services"
        if len(seen) == len(CONFIRM):
            return
        time.sleep(0.15)
    raise RuntimeError("Not every service picked up the new settings: " + ", ".join(sorted(set(CONFIRM) - seen)))


def env_file():
    out = {}
    path = os.path.join(ROOT, ".env")
    if os.path.isfile(path):
        for line in open(path, encoding="utf-8-sig"):
            k, sep, v = line.strip().partition("=")
            if sep and not k.startswith("#"):
                out[k] = v
    return out


def restart(disabled, model):
    """Apply layer and model settings. With the arena settings mounted this rewrites one file (and joins or leaves
    the flat network): no container restarts. Otherwise the stack is started once with the mount."""
    if time.time() - STACK["at"] > 10:   # the page refreshes it every 3s; older means nobody was looking
        STACK["at"] = 0.0
    now = stack_state()
    fast = now["up"] and now.get("arena")
    flat = "network" in disabled
    step = lambda label, fn: {"label": label, "state": "todo", "fn": fn}
    steps = [step("Writing layer and model settings", lambda st: write(st))]
    if not fast:
        steps.insert(0, step("Starting containers with live settings (once, about 20s)", lambda st: boot(st)))
    if not fast and flat or fast and flat != ("network" in now["disabled"]):
        steps.append(step(("Joining" if flat else "Leaving") + " the shared network (every container)",
                          lambda st: set_flat(flat, now["info"])))
    steps.append(step("Confirming every service sees the new settings", lambda st: confirm(rev, st)))
    PROGRESS.clear()
    PROGRESS.update(steps=[{k: v for k, v in x.items() if k != "fn"} for x in steps], started=time.time(),
                    finished=None, ok=None, message="")
    rev = None

    def boot(step):
        env = {**os.environ, "DISABLE_LAYERS": "", "BREAKER_SECONDS": "0", "MOCK_LLM_SEED": "1337",
               "MOCK_LLM_GULLIBLE": "1.0", "MOCK_LLM_HALLUCINATE": "0", "MOCK_LLM_DUMP": "1.0",
               "ORCH_LLM_BASE_URL": MOCK_URL, "STEEL_RUNTIME_DIR": "./runtime/arena"}
        r = subprocess.run(["docker", "compose", "-f", "compose.steel.yaml", "up", "-d", "--build"],
                           cwd=ROOT, env=env, capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError("docker compose failed: " + r.stderr.strip()[-200:])
        P.wait_ready()
        TOKENS.clear()  # new edge: it forgot every login baseline

    def write(st):
        nonlocal rev
        rev = write_settings(disabled, model)

    def work():
        STATE["error"] = ""
        try:
            if not fast:
                write_settings(disabled, model)   # the new containers start with the wanted settings already
            for x, shown in zip(steps, PROGRESS["steps"]):
                shown["state"], t = "active", time.time()
                STATE["busy"] = x["label"] + "..."
                x["fn"](shown)
                shown.update(state="done", secs=round(time.time() - t, 2))
            PROGRESS.update(ok=True, message="Ready: every service runs the new settings. You can send messages.")
        except (RuntimeError, SystemExit, subprocess.CalledProcessError, OSError) as e:
            for st in PROGRESS["steps"]:
                if st["state"] == "active":
                    st["state"] = "failed"
            msg = str(e) if not isinstance(e, SystemExit) else "The stack did not become ready."
            STATE["error"] = msg
            PROGRESS.update(ok=False, message=msg)
        PROGRESS["finished"] = time.time()
        STACK["at"] = 0.0
        STATE["busy"] = ""

    STATE["busy"] = "Applying settings..."
    threading.Thread(target=work, daemon=True).start()


def chat(user, network, message):
    with LOCK:
        ip = P.OTHER_IP if network == "other" else P.HOME_IP
        for fresh in (False, True):  # a kept token stops working once the account signs out or changes credentials
            if fresh or user not in TOKENS:
                TOKENS[user] = P.login(user)
            before = story.snapshot()
            code, body = P.chat(TOKENS[user], message, ip=ip, claimed_user="u_" + user, claimed_email=user + "@steel.example")
            if code != 401:
                break
        result = story.build(user, network, message, code, body, before, story.snapshot(), stack_state())
        if result["approval_id"]:
            result["approval"] = pending(result["approval_id"])
    save({"kind": "chat", "user": user, "network": network, "message": message, "verdict": result["verdict"]})
    return result


def attack(pid):
    name, _, fn = PROBES[pid]
    with LOCK:
        before = story.snapshot()
        result, evidence = P.judge(fn)
        after = story.snapshot()
    result = story.build_probe(pid, name, result, evidence, before, after, stack_state())
    save({"kind": "attack", "id": pid, "verdict": result["verdict"]})
    return result


def pending(approval_id):  # what the approval service tells the approver: a summary, no raw argument values
    code, body = P.req(P.AP + "/pending", headers=P.APPROVER)
    return next((r for r in body["pending"] if r["id"] == approval_id), None) if code == 200 else None


def approve(approval_id, decision):
    code, _ = P.req(P.AP + "/decide", {"id": approval_id, "decision": decision}, P.APPROVER)
    return {"ok": code == 200}


def matrix():  # the committed 20-configuration evidence, same files TRACE.md cites
    ev = os.path.join(ROOT, "docs", "evidence", "redteam")
    runs = [json.load(open(os.path.join(ev, f), encoding="utf8")) for f in sorted(os.listdir(ev)) if f.endswith(".json")]
    return {"configs": [r["label"] for r in runs], "probes": [x["probe"] for x in runs[0]["rows"]],
            "cells": {r["label"]: {x["probe"]: x["result"] for x in r["rows"]} for r in runs}}


def compare(probe, a, b):
    known = evidence.labels()
    if a not in known or b not in known:
        return None
    return {"probe": probe, "about": story.ABOUT.get(probe, ""), "labels": known,
            "a": evidence.run(a, probe), "b": evidence.run(b, probe)}


def logs(since):
    """The audit trail as it is, for the log drawer, with the result of the hash-chain check."""
    code, body = P.req(P.A + f"/events?since={since}")
    if code != 200:
        return {"events": [], "count": 0, "chain": None}
    _, chain = P.req(P.A + "/verify")
    return {"events": [{**e, "explain": story.explain(e)} for e in body["events"][-300:]], "count": body["count"],
            "chain": chain.get("ok")}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json; charset=utf-8"):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(raw)

    def local(self):  # this server can restart containers: refuse requests that another website could make
        return self.headers.get("Host", "") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")

    def do_GET(self):
        path = urlparse(self.path).path
        if not self.local():
            return self.send(403, {"error": "forbidden"})
        if path == "/":
            with open(os.path.join(ROOT, "sim", "index.html"), "rb") as f:
                return self.send(200, f.read(), "text/html; charset=utf-8")
        if path == "/api/state":
            s, env = stack_state(), env_file()
            return self.send(200, {"up": s["up"], "disabled": s["disabled"], "model": s["model"], "layers": LAYERS,
                                   "busy": STATE["busy"], "error": STATE["error"], "progress": PROGRESS, "matrix": matrix_running(),
                                   "real_model": env.get("LLM_MODEL", "") if env.get("LLM_API_KEY") else "",
                                   "attacks": [{"id": k, "name": v[0][len(k) + 1:], "layer": v[1],
                                                "about": story.ABOUT.get(k, "")} for k, v in PROBES.items()]})
        if path == "/api/logs":
            q = urlparse(self.path).query
            try:
                return self.send(200, logs(int(q[6:]) if q.startswith("since=") else 0))
            except Exception:
                return self.send(200, {"events": [], "count": 0, "chain": None})
        if path == "/api/compare":
            q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
            out = compare(q.get("probe", "I3"), q.get("a", "all-on"), q.get("b", "off-auth"))
            return self.send(200, out) if out else self.send(404, {"error": "No saved run with that name."})
        if path == "/api/matrix":
            return self.send(200, matrix())
        if path == "/api/blast":  # its own process: the measurement patches os.environ and module globals
            r = subprocess.run([sys.executable, os.path.join(ROOT, "redteam", "blast_radius.py"), "--json"],
                               capture_output=True, text=True)
            return self.send(502, {"error": "The measurement failed."}) if r.returncode else self.send(200, json.loads(r.stdout))
        self.send(404, {"error": "not_found"})

    def do_POST(self):
        if not self.local() or self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            return self.send(403, {"error": "forbidden"})
        b = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)) or b"{}")
        if STATE["busy"]:
            return self.send(409, {"error": "The stack is restarting. Try again in a moment."})
        if matrix_running():
            return self.send(409, {"error": "The evidence matrix (redteam/run.sh) is using the stack. Wait until it finishes."})
        try:
            if self.path == "/api/chat" and b.get("user") in ("alice", "bob", "admin", "mallory"):
                return self.send(200, chat(b["user"], b.get("network"), str(b.get("message", ""))[:2000]))
            if self.path == "/api/attack" and b.get("id") in PROBES:
                return self.send(200, attack(b["id"]))
            if self.path == "/api/approve" and b.get("decision") in ("approve", "deny"):
                return self.send(200, approve(str(b.get("id")), b["decision"]))
            if self.path == "/api/stack":
                restart([x for x in b.get("disabled", []) if x in LAYERS], b.get("model"))
                return self.send(200, {"ok": True})
        except Exception as e:  # the arena stays alive; the page shows what failed
            save({"kind": "error", "path": self.path, "error": repr(e)})
            return self.send(502, {"error": f"Could not reach the stack ({type(e).__name__}). Is it running?"})
        self.send(400, {"error": "bad_request"})


if __name__ == "__main__":
    print(f"arena on http://127.0.0.1:{PORT}  (log: {SESSION})")
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
