"""Layer 7: human approval for consequential actions.
Agents can only /check (create-or-consume). Only a human holding APPROVER_TOKEN can /decide.
An approval is bound to (action, user, exact args), is single-use and expires after APPROVAL_TTL_SECONDS.
The user's message and the session risk ride along for the human only: they are not part of the binding."""
import hashlib
import json
import os
import threading
import time
import uuid

from common import audit
from common.http import serve

SERVICE_TOKEN = os.environ["APPROVAL_SERVICE_TOKEN"]
APPROVER_TOKEN = os.environ["APPROVER_TOKEN"]
TTL = int(os.environ.get("APPROVAL_TTL_SECONDS", "600"))
REQ = {}      # id -> record
BY_KEY = {}   # binding hash -> id
LOCK = threading.Lock()


def key(action, user, args):
    return hashlib.sha256(json.dumps([action, user, args], sort_keys=True).encode()).hexdigest()


def live(rid):  # an expired request can be neither approved nor honored
    r = REQ.get(rid)
    return r if r and time.time() - r["ts"] <= TTL else None


def handle(req):
    h = req.headers
    with LOCK:
        if req.path == "/check" and req.method == "POST":
            if h.get("X-Service-Token") != SERVICE_TOKEN:
                return 401, {"error": "bad_service_token"}
            b = req.body
            k = key(b["action"], b["user_id"], b.get("args", {}))
            r = live(BY_KEY.get(k))
            if r and r["state"] == "approved":
                r["state"] = "consumed"                 # single use
                audit.emit("approval", "approval_consumed", "allow", user_id=b["user_id"], tool=b["action"], id=r["id"])
                return 200, {"state": "approved", "id": r["id"]}
            if r and r["state"] in ("pending", "denied"):
                return 200, {"state": r["state"], "id": r["id"]}
            rid = uuid.uuid4().hex[:8]                  # none, expired, or previous one already consumed
            REQ[rid] = {"id": rid, "state": "pending", "action": b["action"], "user_id": b["user_id"],
                        "args": b.get("args", {}), "ts": time.time(), "risk": b.get("risk"),
                        # shown on the approver's terminal: printable characters only (no escape sequences)
                        "untrusted_user_text": "".join(c for c in str(b.get("message", ""))[:300] if c.isprintable())}
            BY_KEY[k] = rid
            audit.emit("approval", "approval_requested", "deny", user_id=b["user_id"], tool=b["action"], id=rid)
            return 200, {"state": "pending", "id": rid}
        if req.path in ("/pending", "/decide"):
            if h.get("X-Approver-Token") != APPROVER_TOKEN:
                audit.emit("approval", "approver_auth_failed", "deny", client=req.client)
                return 401, {"error": "human_approver_only"}
            if req.path == "/pending":
                return 200, {"pending": [r for r in REQ.values() if r["state"] == "pending" and live(r["id"])]}
            r = live(req.body.get("id"))
            if not r or r["state"] != "pending":
                return 404, {"error": "no_pending_request"}
            r["state"] = "approved" if req.body.get("decision") == "approve" else "denied"
            r["ts"] = time.time()                       # the user then has a full TTL to retry
            audit.emit("approval", "approval_decided", "info", id=r["id"], decision=r["state"])
            return 200, r
    return 404, {"error": "not_found"}


if __name__ == "__main__":
    serve(handle, 8107, "approval")
