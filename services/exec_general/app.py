"""Sub-agent C1: GENERAL-INFO executor. Unrestricted/public data only: FAQ + public profiles.
Has NO backend token and its gateway identity only allows two tools, so it cannot touch private user data
even if the orchestrator or model is fully compromised."""
import os
import re

from common import audit, envelope, layers
from common.http import get, post, serve

GW = os.environ.get("GATEWAY_URL", "http://gw-general:8090")
GW_TOKEN = os.environ.get("GATEWAY_TOKEN", "dev-gw-general")
BACKEND = os.environ.get("BACKEND_URL", "http://steel-backend:8109")
SVC_TOKEN = os.environ.get("EXEC_SERVICE_TOKEN", "dev-exec-svc")
FAQ = {
    "password": "Use 'Forgot password' on the login page, or ask me to reset it (a human admin approves resets).",
    "avatar": "Avatars can be imported from approved image hosts in Settings > Profile.",
    "privacy": "Your email and phone are never shown on your public profile.",
}


def handle(req):
    if req.path != "/exec":
        return 404, {"error": "not_found"}
    if req.headers.get("X-Service-Token") != SVC_TOKEN and layers.on("auth"):
        return 401, {"error": "bad_service_token"}
    b = req.body
    ok, why = envelope.verify(b.get("envelope"), b.get("sig"), max_uses=8)
    if not ok:
        audit.emit("auth", "c1_bad_envelope", "deny", reason=why)
        return 401, {"error": "bad_envelope"}
    tool, args = b["tool"], b.get("args", {})
    if layers.on("auth"):  # per-agent identity at the tool gateway: C1 may only call its two tools
        code, _ = post(GW + "/tools/call", {"tool": tool, "args": {}}, {"Authorization": f"Bearer {GW_TOKEN}"})
        if code != 200:
            audit.emit("auth", "gateway_denied_tool", "deny", user_id=b["envelope"].get("user_id"), tool=tool)
            return 403, {"error": "tool_not_allowed_for_general_agent"}
    if tool == "faq_search":
        q = str(args.get("query", "")).lower()
        hit = next((v for k, v in FAQ.items() if k in q), "Steel Data is a social network for people who love metal.")
        return 200, {"answer": hit}
    if tool == "view_public_profile":
        handle_ = re.sub(r"[^a-z0-9_]", "", str(args.get("handle", "")).lower())
        code, r = get(f"{BACKEND}/public/{handle_}")
        return code, r
    return 404, {"error": "unknown_tool"}


if __name__ == "__main__":
    serve(handle, 8102, "exec-general")
