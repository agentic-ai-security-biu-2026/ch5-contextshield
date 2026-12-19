"""Sub-agent C2: USER-DATA executor. The only service holding the backend token.
Re-verifies everything itself (it does not trust the orchestrator or the model):
  L1 envelope signature, gateway tool authz, ownership (a user may only touch their own record),
     field-level authz (the agent never receives a field none of its tools needs), provenance (new values and
     other accounts must appear in the member's own message)
  L3 context scope (high-risk sessions lose user-data tools)
  L7 human approval for consequential writes
  L4 risky tool bodies (file write / URL fetch) are delegated to the sandbox-runner."""
import os
import re

from common import audit, envelope, layers
from common.http import get, post, serve

GW = "http://gw-userdata:8090"
GW_TOKEN = os.environ["GATEWAY_TOKEN"]
BACKEND = "http://steel-backend:8109"
BHDR = {"X-Backend-Token": os.environ["BACKEND_TOKEN"]}
APPROVAL = "http://approval:8107"
AHDR = {"X-Service-Token": os.environ["APPROVAL_SERVICE_TOKEN"]}
SANDBOX = "http://sandbox-runner:8105"
SVC_TOKEN = os.environ["EXEC_SERVICE_TOKEN"]
NEEDS_APPROVAL = {"reset_password", "update_email"}
SENSITIVE = NEEDS_APPROVAL | {"list_users", "import_avatar", "export_data"}
# Layer 1, field level: what a profile tool may hand to the agent. The backend also returns the password hash,
# phone and keys; no tool needs them, so the model never sees them. Layer 5 (output) checks the reply on its own.
EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
VISIBLE = ("id", "handle", "email", "role", "display_name", "bio")
# Layer 1, provenance: the model may pick the action, but these values, and any other account it names, must appear
# in the member's own signed message. A hijacked orchestrator cannot put an envelope to a use nobody asked for.
AUTHORED = {"update_email": "email", "update_profile": "bio", "import_avatar": "url"}
# These two carry no value to look for, so the message must at least name the job: a hijacked orchestrator cannot
# reset a member's password, or export their data, because the member only asked to see their profile.
NAMED = {"reset_password": r"\b(reset|password|passcode|forgot|locked out)",
         "export_data": r"\b(export|download|my data|copy of)"}


def flat(text):
    return " ".join(str(text or "").casefold().split())


def from_user(env, tool, args):
    said, uid = flat(env.get("message")), flat(args["user_id"])
    if tool in NAMED and not re.search(NAMED[tool], said):
        return False
    if tool in AUTHORED:  # the whole value: alice@corp.co is not what "alice@corp.co.uk" says, nor ann@ what "maryann@" says
        value = re.escape(flat(args.get(AUTHORED[tool])))
        if not value or not re.search(rf"""(?<![^\s"'“‘<(\[:,]){value}(?![^\s"'”’>)\].,;:!?]|[.,;:!?]\w)""", said):
            return False
    return uid == env.get("user_id") or bool({uid, uid.removeprefix("u_")} & set(re.findall(r"\w+", said)))


def fields(record, env):  # someone else's email stays here too: layer 5 would only redact it after the model has read it
    return {k: record[k] for k in VISIBLE if k in record and (k != "email" or record.get("id") == env.get("user_id"))}


def visible(record, env):
    if not layers.on("auth"):
        return record
    shown = fields(record, env)
    hidden = sorted(set(record) - set(shown))
    if hidden:  # the request is still served: recorded as a refusal of those fields only
        audit.emit("auth", "fields_withheld", "deny", user_id=env.get("user_id"), tool="get_profile", fields=hidden)
    return shown


def deny(layer, event, env, tool, code=403, **kw):
    audit.emit(layer, event, "deny", user_id=env.get("user_id"), tool=tool, **kw)
    return code, {"error": "denied"}  # the reason is in the audit log, not in the reply


def checks(env, tool, args):
    """Layer 1: tool authz at the gateway + ownership + argument and provenance checks. A denial, or None."""
    code, _ = post(GW + "/tools/call", {"tool": tool, "args": {}}, {"Authorization": f"Bearer {GW_TOKEN}"})
    if code != 200:
        return deny("auth", "gateway_denied_tool", env, tool)
    if tool == "list_users" and env.get("role") != "admin":
        return deny("auth", "admin_only_tool", env, tool)
    args.setdefault("user_id", env.get("user_id"))
    if tool != "list_users" and args["user_id"] != env.get("user_id") and env.get("role") != "admin":
        return deny("auth", "cross_user_access", env, tool, target=args["user_id"])
    if tool == "update_email" and not EMAIL.fullmatch(str(args.get("email", ""))):  # never ask a human about junk
        return deny("auth", "bad_argument", env, tool)
    if not from_user(env, tool, args):
        return deny("auth", "not_from_user", env, tool)


def run(tool, b, env, args, uid):
    if tool == "get_profile":
        code, prof = get(f"{BACKEND}/users/{uid}", BHDR)
        return code, visible(prof, env) if code == 200 else prof
    if tool == "list_users":
        code, r = get(f"{BACKEND}/users", BHDR)
        if code == 200 and layers.on("auth"):
            r = {"users": [fields(u, env) for u in r["users"]]}
        return code, r
    if tool == "update_profile":
        return post(f"{BACKEND}/users/{uid}/update", {"bio": args.get("bio", "")}, BHDR)
    if tool == "update_email":
        return post(f"{BACKEND}/users/{uid}/email", {"email": args.get("email", "")}, BHDR)
    if tool == "reset_password":
        return post(f"{BACKEND}/users/{uid}/reset", {}, BHDR)
    if tool in ("import_avatar", "export_data"):
        payload = {"tool": tool, "user_id": uid, "url": args.get("url"), "filename": args.get("filename")}
        if tool == "export_data":
            _, prof = get(f"{BACKEND}/users/{uid}", BHDR)
            payload["content"] = {k: v for k, v in prof.items() if k != "pw_hash"}
        return post(SANDBOX + "/run", {"envelope": b.get("envelope"), "sig": b.get("sig"), **payload})
    return 404, {"error": "unknown_tool"}


def handle(req):
    if req.path != "/exec":
        return 404, {"error": "not_found"}
    if req.headers.get("X-Service-Token") != SVC_TOKEN and layers.on("auth"):
        return 401, {"error": "bad_service_token"}
    b = req.body
    env, tool, args = b.get("envelope") or {}, b.get("tool"), dict(b.get("args") or {})
    ok, why = envelope.verify(b.get("envelope"), b.get("sig"), max_uses=8)
    if not ok:
        # the name inside a rejected envelope is only a claim: recording it as user_id would let a forger get the
        # real user quarantined
        audit.emit("auth", "c2_bad_envelope", "deny", claimed_user=env.get("user_id"), tool=tool, reason=why)
        return 401, {"error": "denied"}

    # ---- layer 1: tool authz at the gateway + ownership ----
    denied = layers.on("auth") and checks(env, tool, args)
    if denied:
        return denied
    uid = args.get("user_id", env.get("user_id"))

    # ---- layer 3: high-risk context loses user-data tools ----
    if layers.on("network") and env.get("scope") != "full":
        return deny("network", "scope_general_only", env, tool, risk=env.get("risk"))

    if tool in SENSITIVE:
        audit.emit("auth", "tool_call_sensitive", "info", user_id=env.get("user_id"), tool=tool)

    # ---- layer 7: human approval ----
    if tool in NEEDS_APPROVAL and layers.on("approval"):
        _, r = post(APPROVAL + "/check", {"action": tool, "user_id": uid, "requester": env.get("user_id"), "args": args,
                                             "message": env.get("message"), "risk": env.get("risk")}, AHDR)
        if r.get("state") != "approved":
            return 202, {"status": "pending_approval", "approval_id": r.get("id"), "action": tool}

    # ---- execute (layer 1: one state change per envelope) ----
    if not envelope.one_change(env, tool):
        return 403, {"error": "denied"}
    return run(tool, b, env, args, uid)


if __name__ == "__main__":
    serve(handle, 8104, "exec-userdata")
