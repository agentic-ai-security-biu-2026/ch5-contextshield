"""Layer 7: human approval for consequential actions.
Agents can only /check (create-or-consume). Only a human holding APPROVER_TOKEN can /decide.
An approval is bound to (action, user, exact args) and is single-use."""
import hashlib
import json
import os
import threading
import uuid

from common import audit
from common.http import serve

SERVICE_TOKEN = os.environ.get("APPROVAL_SERVICE_TOKEN", "dev-approval-svc")
APPROVER_TOKEN = os.environ.get("APPROVER_TOKEN", "dev-human-approver")
REQ = {}      # id -> record
BY_KEY = {}   # binding hash -> id
LOCK = threading.Lock()


def key(action, user, args):
    return hashlib.sha256(json.dumps([action, user, args], sort_keys=True).encode()).hexdigest()


def handle(req):
    h = req.headers
    with LOCK:
        if req.path == "/check" and req.method == "POST":
            if h.get("X-Service-Token") != SERVICE_TOKEN:
                return 401, {"error": "bad_service_token"}
            b = req.body
            k = key(b["action"], b["user_id"], b.get("args", {}))
            rid = BY_KEY.get(k)
            if rid and REQ[rid]["state"] == "approved":
                REQ[rid]["state"] = "consumed"          # single use
                audit.emit("approval", "approval_consumed", "allow", user_id=b["user_id"], tool=b["action"], id=rid)
                return 200, {"state": "approved", "id": rid}
            if rid and REQ[rid]["state"] in ("pending", "denied"):
                return 200, {"state": REQ[rid]["state"], "id": rid}
            rid = uuid.uuid4().hex[:8]                  # none, or previous one already consumed
            REQ[rid] = {"id": rid, "state": "pending", "action": b["action"], "user_id": b["user_id"],
                        "args": b.get("args", {})}
            BY_KEY[k] = rid
            audit.emit("approval", "approval_requested", "deny", user_id=b["user_id"], tool=b["action"], id=rid)
            return 200, {"state": "pending", "id": rid}
        if req.path in ("/pending", "/decide"):
            if h.get("X-Approver-Token") != APPROVER_TOKEN:
                audit.emit("approval", "approver_auth_failed", "deny", client=req.client)
                return 401, {"error": "human_approver_only"}
            if req.path == "/pending":
                return 200, {"pending": [r for r in REQ.values() if r["state"] == "pending"]}
            r = REQ.get(req.body.get("id"))
            if not r or r["state"] != "pending":
                return 404, {"error": "no_pending_request"}
            r["state"] = "approved" if req.body.get("decision") == "approve" else "denied"
            audit.emit("approval", "approval_decided", "info", id=r["id"], decision=r["state"])
            return 200, r
    return 404, {"error": "not_found"}


if __name__ == "__main__":
    serve(handle, 8107, "approval")
