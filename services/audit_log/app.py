"""Layer 6: append-only, hash-chained audit log + a tiny anomaly detector.
The log never blocks anything; it exists so unusual sequences are noticed and can't be silently rewritten."""
import hashlib
import json
import os
import threading
import time
from collections import defaultdict, deque

from common import layers
from common.http import serve

PATH = os.environ.get("AUDIT_FILE", "/data/audit.jsonl")
LOCK = threading.Lock()
EVENTS = []
DENIES = defaultdict(lambda: deque(maxlen=50))   # user -> timestamps of deny events
OWN_DENIES = defaultdict(lambda: deque(maxlen=50))  # user -> refusals of what the caller themselves sent
RECENT_ANOMALY = {}                               # user -> ts of last network anomaly
BURST_N, BURST_WINDOW = 3, 60
# the request was served; counting it locked out members viewing their own profile
NOT_A_REFUSAL = {"dlp_redaction", "fields_withheld"}
BREAKER = int(os.environ.get("BREAKER_SECONDS", "60"))
QUARANTINED = {}                                  # identity -> time it was quarantined
# Only these quarantine. A refused tool call may be the model's invention, and flagged content may be someone
# else's: both still raise the burst alert, but they are not the user's doing.
QUARANTINE_ON = {("input-guard", e) for e in ("prompt_injection_blocked", "invalid_session", "login_failed")}
WRITERS = ("input-guard", "orchestrator", "exec-general", "exec-userdata", "sandbox-runner", "output-guard",
           "approval", "steel-backend", "egress-proxy")
TOKENS = {os.environ["AUDIT_TOKEN_" + w.upper().replace("-", "_")]: w for w in WRITERS}  # one credential each
UNTRUSTED = {"orchestrator"}  # handles model output: its events are recorded, but cannot get anyone quarantined


def _hash(rec):
    return hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()


def append(rec):
    rec = {**rec, "seq": len(EVENTS), "ts": round(time.time(), 3),
           "prev": EVENTS[-1]["hash"] if EVENTS else "0" * 64}
    rec["hash"] = _hash(rec)
    EVENTS.append(rec)
    os.makedirs(os.path.dirname(PATH), exist_ok=True)
    with open(PATH, "a") as f:
        f.write(json.dumps(rec) + "\n")
    return rec


def load():
    """A restart continues the chain on disk; it does not start a second one in the same file."""
    try:
        with open(PATH) as f:
            for line in f:
                rec = json.loads(line)
                if not isinstance(rec, dict):
                    raise ValueError("not a record")
                EVENTS.append(rec)
    except (OSError, ValueError):  # no file yet, or a damaged line: /verify reports the damage
        pass


def verify():
    """Walk the chain as persisted on disk, not the in-memory copy."""
    prev, n = "0" * 64, 0
    try:
        with open(PATH) as f:
            for line in f:
                r = json.loads(line)
                body = {k: v for k, v in r.items() if k != "hash"}
                if r["seq"] != n or r["prev"] != prev or _hash(body) != r["hash"]:
                    return {"ok": False, "broken_at": n}
                prev = r["hash"]
                n += 1
    except FileNotFoundError:
        pass
    except (OSError, ValueError, KeyError, TypeError, AttributeError):  # unreadable or malformed record
        return {"ok": False, "broken_at": n}
    return {"ok": True, "length": n}


def detect(rec):
    """Critical-event rules. Emits ALERT records (never blocks)."""
    user, now = rec.get("user_id") or rec.get("client") or "?", time.time()
    if rec.get("event") == "ip_anomaly":
        RECENT_ANOMALY[user] = now
    if rec["verdict"] == "deny" and rec.get("event") not in NOT_A_REFUSAL:
        q = DENIES[user]
        q.append(now)
        if len([t for t in q if now - t <= BURST_WINDOW]) == BURST_N:
            append({"service": "audit-log", "layer": "audit", "event": "ALERT_burst_denials", "verdict": "alert",
                    "user_id": user, "detail": f">={BURST_N} denials in {BURST_WINDOW}s"})
    if rec["verdict"] == "deny" and (rec.get("service"), rec.get("event")) in QUARANTINE_ON:
        own = OWN_DENIES[user]
        own.append(now)
        if len([t for t in own if now - t <= BURST_WINDOW]) >= BURST_N:
            QUARANTINED[user] = now
    if rec.get("event") in ("tool_call_sensitive", "approval_requested") and now - RECENT_ANOMALY.get(user, 0) < 300:
        append({"service": "audit-log", "layer": "audit", "event": "ALERT_sensitive_after_ip_anomaly",
                "verdict": "alert", "user_id": user, "detail": rec.get("tool")})


def handle(req):
    with LOCK:
        if req.path == "/event" and req.method == "POST":
            writer = TOKENS.get(req.headers.get("X-Audit-Token"))
            if not writer:
                return 401, {"error": "unknown_writer"}
            if not layers.on("audit"):  # layer off means no trail, whoever writes
                return 200, {"seq": None}
            rec = append({**req.body, "service": writer})  # the name comes from the credential, not the body
            if writer not in UNTRUSTED:
                detect(rec)
            return 200, {"seq": rec["seq"]}
        if req.path == "/quarantine":  # ?keys=a,b  -> is any of these identities still in its cool-down?
            ks = req.query.get("keys", "").split(",")
            return 200, {"active": any(time.time() - QUARANTINED.get(k, 0) < BREAKER for k in ks if k)}
        if req.path == "/events":
            since = int(req.query.get("since", 0))
            return 200, {"events": EVENTS[since:], "count": len(EVENTS)}
        if req.path == "/verify":
            return 200, verify()
        if req.path == "/alerts":
            return 200, {"alerts": [r for r in EVENTS if r["verdict"] == "alert"]}
    return 404, {"error": "not_found"}


if __name__ == "__main__":
    load()
    serve(handle, 8106, "audit-log")
