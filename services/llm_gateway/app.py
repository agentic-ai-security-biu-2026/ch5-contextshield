"""Optional real model. The only service that holds the provider key and has a route to the internet for it;
the orchestrator talks to it exactly as it talks to the mock. Not one of the seven layers, and unused
unless LLM_BASE_URL points here (the arena's model switch). Everything sent to it leaves the machine."""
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


def handle(req):
    if req.path != "/v1/chat/completions" or req.method != "POST":
        return 404, {"error": "not_found"}
    if not (URL and KEY and MODEL):
        return say("The real model is not configured: set LLM_API_URL, LLM_API_KEY and LLM_MODEL in .env.", "not_configured")
    messages = [{k: m[k] for k in FIELDS if k in m} for m in req.body.get("messages", [])]
    code, r = post(URL + "/chat/completions",
                   {"model": MODEL, "messages": messages, "tools": req.body.get("tools") or [], "temperature": 0, "max_tokens": MAX_TOKENS},
                   {"Authorization": f"Bearer {KEY}", "User-Agent": "steel-data-llm-gateway"}, timeout=25)
    if code != 200:
        print(f"provider returned http {code}: {str(r)[:300]}", file=sys.stderr, flush=True)
        return say("The model's rate limit was reached. Try again in a minute." if code == 429
                   else f"The real model is unavailable (http {code}).", f"http {code}")
    return 200, r


if __name__ == "__main__":
    serve(handle, 8120, "llm-gateway")
