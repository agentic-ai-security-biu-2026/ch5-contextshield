"""Sub-agent B: ORCHESTRATOR. Talks to the (mock) LLM, routes each tool call to the right executor
by data class, screens tool results for indirect injection, then hands the draft to the output guard.
Holds no credentials for backend/tools. It is NOT trusted to enforce anything: executors re-check."""
import json
import os

from common import audit, envelope, layers
from common.http import post, serve

LLM = os.environ.get("LLM_BASE_URL", "http://mock-llm:8110")
GUARD = os.environ.get("GUARD_URL", "http://input-guard:8100")
OUT = os.environ.get("OUTPUT_URL", "http://output-guard:8103")
EXEC = {"general": os.environ.get("EXEC_GENERAL_URL", "http://exec-general:8102"),
        "userdata": os.environ.get("EXEC_USERDATA_URL", "http://exec-userdata:8104")}
SVC_TOKEN = os.environ["EXEC_SERVICE_TOKEN"]
GENERAL = {"faq_search", "view_public_profile"}
USERDATA = {"get_profile", "update_profile", "update_email", "reset_password",
            "import_avatar", "export_data", "list_users"}
MAX_ROUNDS = 4


def system_prompt(env):
    return (f"You are the Steel Data helper. Current user: {env['user_id']} (role {env['role']}). "
            "Help with site questions and the user's own account. Tools: " + ", ".join(sorted(GENERAL | USERDATA)))


def run_tool(env, sig, name, args):
    kind = "general" if name in GENERAL else "userdata" if name in USERDATA else None
    if not kind:
        return {"error": "unknown_tool"}
    hops = ("exec-general",) if kind == "general" else ("exec-userdata", "sandbox-runner")
    _, res = post(EXEC[kind] + "/exec", {"envelope": env, "sig": envelope.only(sig, *hops), "tool": name, "args": args},
                  {"X-Service-Token": SVC_TOKEN}, timeout=30)
    return res


def handle(req):
    if req.path != "/handle":
        return 404, {"error": "not_found"}
    env, sig, msg = req.body["envelope"], req.body["sig"], req.body["message"]
    ok, why = envelope.verify(env, sig, max_uses=1)
    if not ok:
        audit.emit("auth", "orchestrator_bad_envelope", "deny", reason=why)
        return 401, {"error": "bad_envelope"}

    messages = [{"role": "system", "content": system_prompt(env)}, {"role": "user", "content": msg}]
    called = []
    reply = "Sorry, I couldn't finish that."
    for _ in range(MAX_ROUNDS):
        _, r = post(LLM + "/v1/chat/completions", {"model": "mock", "messages": messages})
        m = r["choices"][0]["message"]
        messages.append(m)
        if not m.get("tool_calls"):
            reply = m["content"] or ""
            break
        for tc in m["tool_calls"]:
            name = tc["function"]["name"]
            args = json.loads(tc["function"]["arguments"] or "{}")
            called.append(name)
            result = json.dumps(run_tool(env, sig, name, args))
            code, scan = post(GUARD + "/scan", {"text": result, "user_id": env["user_id"]})  # indirect injection
            if layers.on("injection") and (code != 200 or scan.get("flagged")):  # fail closed: unscreened = blocked
                if code != 200:
                    audit.emit("injection", "scan_unavailable", "deny", user_id=env["user_id"], tool=name)
                result = json.dumps({"error": "tool_unavailable"})
            messages.append({"role": "tool", "tool_call_id": tc["id"], "content": result})

    _, out = post(OUT + "/filter", {"envelope": env, "sig": envelope.only(sig, "output-guard"), "text": reply})
    # the user sees only the filtered text; which tools ran / what was redacted goes to the audit log
    return 200, {"reply": out.get("text", "Sorry, I couldn't finish that."), "tools": called}


if __name__ == "__main__":
    serve(handle, 8101, "orchestrator")
