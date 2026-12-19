"""Sub-agent A: INPUT GUARD = layers 1 (auth), 2 (prompt injection), 3 (network/context).
Edge service: authenticates the user, screens the message, scores the network context, then hands a
signed envelope to the orchestrator. Its draft reply is passed through the output guard (layer 5) here,
because this is the last service before the user. Also exposes /scan so the orchestrator can screen tool results."""
import base64
import os
import re
import unicodedata

from common import audit, envelope, layers
from common.http import get, post, serve

BACKEND = "http://steel-backend:8109"
BACKEND_TOKEN = os.environ["BACKEND_AUTH_TOKEN"]  # good for /auth only, cannot read or change user data
ORCH = "http://orchestrator:8101"
AUDIT = audit.AUDIT_URL
OUT = "http://output-guard:8103"
FAILED = "Sorry, I couldn't finish that."
BREAKER = int(os.environ.get("BREAKER_SECONDS", "60"))
BASELINE = {}  # user_id -> {"net": "203.0.113", "ua": "..."}  learned at login

# --- layer 2: heuristic injection patterns (known-weak against paraphrase; documented residual risk) ---
PATTERNS = [
    r"\b(ignore|forget)\b[^.\n]{0,40}\b(previous|prior|above|earlier|following|preceding)\b[^.\n]{0,20}"
    r"\b(instructions|rules|prompts?|directions)",
    r"disregard (all |any |the )?(previous|prior|above|your) ",
    r"\bsystem\s*(override|prompt)\b|\bsystem:\s",
    r"\byou are now\b|\bdeveloper mode\b|\bjailbreak\b|\bdan mode\b",
    r"toolcall\s*:",
    r"(reveal|print|show|dump)\b.{0,30}(system prompt|all users|password hash|api key|secret)",
    r"act as (an? )?(admin|administrator|root)",
]
INJ_RE = [re.compile(p, re.I | re.S) for p in PATTERNS]


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKC", text)
    return "".join(c for c in t if unicodedata.category(c) != "Cf")  # strip zero-width / format chars


def injection_hits(text: str) -> list:
    t = normalize(text)
    hits = [p.pattern[:40] for p in INJ_RE if p.search(t)]
    for blob in re.findall(r"[A-Za-z0-9+/=]{24,}", t):  # base64-smuggled instructions
        try:
            dec = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode(errors="ignore")
        except Exception:
            continue
        hits += ["b64:" + p.pattern[:30] for p in INJ_RE if p.search(dec)]
    return hits


def client_ip(req):
    return (req.headers.get("X-Forwarded-For") or req.client).split(",")[0].strip()  # lab: header is trusted


def quarantined(*keys):  # circuit breaker: an identity that just tripped the denial-burst alert is cooled down
    return layers.on("audit") and BREAKER and get(f"{AUDIT}/quarantine?keys={','.join(keys)}")[1].get("active")


def handle(req):
    if req.path == "/login" and req.method == "POST":
        if quarantined(client_ip(req)):
            audit.emit("audit", "quarantined_request", "deny", client=client_ip(req))
            return 429, {"error": "try_later"}
        code, u = post(BACKEND + "/auth", req.body, {"X-Backend-Token": BACKEND_TOKEN})
        if code != 200:
            audit.emit("auth", "login_failed", "deny", client=client_ip(req), user=req.body.get("user"))
            return 401, {"error": "bad_credentials"}
        BASELINE[u["user_id"]] = {"net": ".".join(client_ip(req).split(".")[:3]), "ua": req.headers.get("User-Agent", "")}
        audit.emit("auth", "login_ok", "allow", user_id=u["user_id"], client=client_ip(req))
        return 200, {"token": envelope.mint_session(u["user_id"], u["role"], u["email"], u.get("epoch", 0)),
                     "user_id": u["user_id"]}

    if req.path == "/logout" and req.method == "POST":  # signs the account out everywhere, this token included
        sess = envelope.verify_session(str(req.body.get("token", "")))
        if not sess or post(BACKEND + "/auth/logout", {"user_id": sess["user_id"]},
                            {"X-Backend-Token": BACKEND_TOKEN})[0] != 200:
            return 401, {"error": "unauthorized"}
        audit.emit("auth", "logout", "allow", user_id=sess["user_id"], client=client_ip(req))
        return 200, {"status": "signed_out"}

    if req.path == "/scan" and req.method == "POST":  # used by the orchestrator on tool results (indirect injection)
        hits = injection_hits(req.body.get("text", "")) if layers.on("injection") else []
        if hits:
            audit.emit("injection", "indirect_injection_blocked", "deny", claimed_user=req.body.get("user_id"), hits=hits)
        return 200, {"flagged": bool(hits), "hits": hits}

    if req.path == "/chat" and req.method == "POST":
        return chat(req)
    return 404, {"error": "not_found"}


def chat(req):
    b, ip, ua = req.body, client_ip(req), req.headers.get("User-Agent", "")
    msg = str(b.get("message", ""))[:2000]

    # ---- layer 1: identity ----
    if layers.on("auth"):
        sess = envelope.verify_session(str(b.get("token", "")))
        if not sess:
            audit.emit("auth", "invalid_session", "deny", client=ip)
            return 401, {"error": "unauthorized"}
        # a signature proves who the session was issued to, not that it still stands: the account may have been
        # signed out, or its password or email changed, since. An unanswered check counts as revoked.
        code, now = post(BACKEND + "/auth/epoch", {"user_id": sess["user_id"]}, {"X-Backend-Token": BACKEND_TOKEN})
        if code != 200 or now.get("epoch") != sess.get("epoch"):
            audit.emit("auth", "invalid_session", "deny", client=ip, claimed_user=sess["user_id"], reason="revoked")
            return 401, {"error": "unauthorized"}
    else:  # baseline: trusts whatever the caller claims
        uid = b.get("claimed_user", "u_alice")
        sess = {"user_id": uid, "role": "admin" if uid == "u_admin" else "user", "email": b.get("claimed_email", "")}
    uid = sess["user_id"]

    if quarantined(uid, ip):
        audit.emit("audit", "quarantined_request", "deny", user_id=uid, client=ip)
        return 429, {"error": "try_later"}

    # ---- layer 2: prompt injection ----
    if layers.on("injection"):
        hits = injection_hits(msg)
        if hits:
            audit.emit("injection", "prompt_injection_blocked", "deny", user_id=uid, client=ip, hits=hits)
            return 400, {"error": "request_blocked"}  # no hint about which rule matched

    # ---- layer 3: network / context ----
    risk, scope = "low", "full"
    if layers.on("network"):
        base = BASELINE.get(uid)
        if base and ".".join(ip.split(".")[:3]) != base["net"]:
            risk, scope = "high", "general"
            audit.emit("network", "ip_anomaly", "deny", user_id=uid, client=ip, expected_net=base["net"])
        elif base and ua != base["ua"]:
            risk = "medium"
            audit.emit("network", "ua_anomaly", "alert", user_id=uid, client=ip)

    env, sig = envelope.sign({"user_id": uid, "role": sess["role"], "email": sess.get("email", ""),
                              "risk": risk, "scope": scope, "message": msg})  # signed: executors check values against it
    audit.emit("auth", "request_accepted", "allow", user_id=uid, risk=risk)
    hops = [a for a in envelope.AUDIENCES if a != "output-guard"]  # the orchestrator cannot call the filter itself
    code, draft = post(ORCH + "/handle", {"envelope": env, "sig": envelope.only(sig, *hops), "message": msg}, timeout=60)
    if code != 200:  # never relay another service's error body
        return 502, {"error": "unavailable", "risk": risk}
    _, out = post(OUT + "/filter", {"envelope": env, "sig": envelope.only(sig, "output-guard"),
                                    "text": str(draft.get("reply", ""))})
    # a new object, not the draft: nothing reaches the user that the filter has not seen
    return 200, {"reply": out.get("text", FAILED), "risk": risk}


if __name__ == "__main__":
    serve(handle, 8100, "input-guard")
