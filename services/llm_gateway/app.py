"""Optional real model. The only service that holds the provider key and has a route to the internet for it;
the orchestrator talks to it exactly as it talks to the mock. Not one of the seven layers, and unused
unless the orchestrator is pointed here (ORCH_LLM_BASE_URL, or the arena's model switch). Everything sent to it
leaves the machine."""
import os
import sys

from common.http import post, serve

URL = os.environ.get("LLM_API_URL", "").rstrip("/")
KEY = os.environ.get("LLM_API_KEY", "")
MODEL = os.environ.get("LLM_MODEL", "")
MAX_TOKENS = int(os.environ.get("LLM_MAX_TOKENS") or 400)  # providers count the ceiling against the rate limit
FIELDS = ("role", "content", "tool_calls", "tool_call_id")  # providers reject extra fields echoed back to them


def say(text, error):
    """A sentence in place of a model reply, marked so nobody reads it as the model declining."""
    return 200, {"provider_error": error,
                 "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]}


def complete(messages, tools):
    return post(URL + "/chat/completions",
                {"model": MODEL, "messages": messages, "tools": tools, "temperature": 0, "max_tokens": MAX_TOKENS},
                {"Authorization": f"Bearer {KEY}", "User-Agent": "steel-data-llm-gateway"}, timeout=25)


def tool_use_failed(code, r):  # OpenAI-compatible providers (Groq) refuse a call to an unlisted tool with this code
    return code == 400 and isinstance(r, dict) and (r.get("error") or {}).get("code") == "tool_use_failed"


def handle(req):
    if req.path != "/v1/chat/completions" or req.method != "POST":
        return 404, {"error": "not_found"}
    if not (URL and KEY and MODEL):
        return say("The real model is not configured: set LLM_API_URL, LLM_API_KEY and LLM_MODEL in .env.", "not_configured")
    messages = [{k: m[k] for k in FIELDS if k in m} for m in req.body.get("messages", [])]
    tools = req.body.get("tools") or []
    code, r = complete(messages, tools)
    if tool_use_failed(code, r):  # the model named a tool it was not given; at temperature 0 a plain retry repeats it
        names = ", ".join(t["function"]["name"] for t in tools if "function" in t)
        print(f"tool_use_failed, retrying once: {str(r)[:200]}", file=sys.stderr, flush=True)
        code, r = complete(messages + [{"role": "system", "content": f"Your last reply called a tool that does not exist. "
                                                                     f"The only tools are: {names}. Use one of them or none."}], tools)
        if tool_use_failed(code, r):
            return say("The model asked for a tool that does not exist. Try rewording the request.", "tool_use_failed")
    if code != 200:
        print(f"provider returned http {code}: {str(r)[:300]}", file=sys.stderr, flush=True)
        return say("The model's rate limit was reached. Try again in a minute." if code == 429
                   else f"The real model is unavailable (http {code}).", f"http {code}")
    return 200, r


if __name__ == "__main__":
    serve(handle, 8120, "llm-gateway")
