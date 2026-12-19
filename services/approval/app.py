"""Layer 7: human approval for consequential actions.
Agents can only /check (create-or-consume). Only a human holding APPROVER_TOKEN can /decide.
An approval is bound to (action, requester, target account, the args the action uses) and is single-use.
It lives APPROVAL_TTL_SECONDS: a request must be decided within that time of being made, and an approval must be
used within that time of being decided.
The approver sees a summary (requester, action, target, expiry, masked arguments, masked message, risk). Raw argument
values are hashed for the binding and not stored."""
import hashlib
import json
import os
import re
import threading
import time
import uuid

from common import audit, layers
from common.http import serve

SERVICE_TOKEN = os.environ["APPROVAL_SERVICE_TOKEN"]
APPROVER_TOKEN = os.environ["APPROVER_TOKEN"]
TTL = int(os.environ.get("APPROVAL_TTL_SECONDS", "600"))
REQ = {}      # id -> record
BY_KEY = {}   # binding hash -> id
LOCK = threading.Lock()
USED = {"reset_password": (), "update_email": ("email",)}  # what the executor acts on, besides the target account


def key(action, requester, user, args):
    return hashlib.sha256(json.dumps([action, requester, user, args], sort_keys=True).encode()).hexdigest()


def same(value):  # letter case and outer spaces make no new request; ASCII only, where lower() merges no other letters
    value = value.strip() if isinstance(value, str) else value
    return value.lower() if isinstance(value, str) and value.isascii() else value


def safe(text):
    """For the approver's terminal: printable only, addresses keep first letter and domain, long secrets and numbers
    are cut. A short password typed into the chat cannot be recognised and would still show."""
    text = "".join(c for c in str(text)[:300] if c.isprintable())
    text = re.sub(r"([\w.+-])[\w.+-]*@([\w.-]+)", r"\1***@\2", text)
    return re.sub(r"(?=[\w$./+-]*\d)[\w$./+-]{16,}|\+?\d[\d -]{6,}\d", "[redacted]", text)


def summary(args):  # only these two fields are understood well enough to show
    return {k: safe(v) if k in ("user_id", "email") else "<hidden>" for k, v in args.items()}


def live(rid):  # an expired request can be neither approved nor honored
    r = REQ.get(rid)
    return r if r and time.time() - r["ts"] <= TTL else None


def view(r):
    left = max(0, int(r["ts"] + TTL - time.time()))
    # with identity off nobody checked who asked: the approver must not read the name as proven
    checked = {} if layers.on("auth") else {"identity": "NOT VERIFIED (auth layer off)"}
    return {**r, **checked, "expires_in_seconds": left,
            "expires_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(r["ts"] + TTL))}


def handle(req):
    h = req.headers
    with LOCK:
        if req.path == "/check" and req.method == "POST":
            if h.get("X-Service-Token") != SERVICE_TOKEN:
                return 401, {"error": "bad_service_token"}
            b = req.body
            args, used = b.get("args", {}), USED.get(b["action"])
            if used is not None:  # what the action ignores makes no new request and is not shown; unlisted: all counts
                args = {a: same(args[a]) for a in used if a in args}
            k = key(b["action"], b.get("requester"), same(b["user_id"]), args)
            r = live(BY_KEY.get(k))
            if r and r["state"] == "approved":
                r["state"] = "consumed"                 # single use
                audit.emit("approval", "approval_consumed", "allow", user_id=b["user_id"], tool=b["action"], id=r["id"])
                return 200, {"state": "approved", "id": r["id"]}
            if r and r["state"] in ("pending", "denied"):
                # logged every time: a repeated request is refused again, and the trail must show which layer did it
                audit.emit("approval", "approval_still_pending" if r["state"] == "pending" else "approval_denied", "deny",
                           user_id=b["user_id"], tool=b["action"], id=r["id"])
                return 200, {"state": r["state"], "id": r["id"]}
            rid = uuid.uuid4().hex[:8]                  # none, expired, or previous one already consumed
            REQ[rid] = {"id": rid, "state": "pending", "requester": b.get("requester"), "action": b["action"],
                        "user_id": b["user_id"], "args_summary": summary(args), "risk": b.get("risk"),
                        "untrusted_user_text": safe(b.get("message", "")), "ts": time.time()}
            BY_KEY[k] = rid
            audit.emit("approval", "approval_requested", "deny", user_id=b["user_id"], tool=b["action"], id=rid)
            return 200, {"state": "pending", "id": rid}
        if req.path in ("/pending", "/decide"):
            if h.get("X-Approver-Token") != APPROVER_TOKEN:
                audit.emit("approval", "approver_auth_failed", "deny", client=req.client)
                return 401, {"error": "human_approver_only"}
            if req.path == "/pending":
                return 200, {"pending": [view(r) for r in REQ.values() if r["state"] == "pending" and live(r["id"])]}
            r = live(req.body.get("id"))
            if not r or r["state"] != "pending":
                return 404, {"error": "no_pending_request"}
            r["state"] = "approved" if req.body.get("decision") == "approve" else "denied"
            r["ts"] = time.time()                       # the user then has a full TTL to retry
            audit.emit("approval", "approval_decided", "info", id=r["id"], decision=r["state"])
            return 200, view(r)
    return 404, {"error": "not_found"}


if __name__ == "__main__":
    serve(handle, 8107, "approval")
