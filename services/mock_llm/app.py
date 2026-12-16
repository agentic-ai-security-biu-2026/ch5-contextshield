"""Simulated, NON-DETERMINISTIC LLM exposed as an OpenAI-compatible API (/v1/chat/completions).

Deliberately gullible: it obeys instructions that appear in user text AND in tool results (indirect
injection), sometimes hallucinates an extra cross-user tool call, and sometimes dumps raw tool JSON.
Knobs: MOCK_LLM_SEED (unset = truly random), MOCK_LLM_GULLIBLE, MOCK_LLM_HALLUCINATE, MOCK_LLM_DUMP.
Swap for a real model by pointing the orchestrator's LLM_BASE_URL elsewhere.
"""
import json
import os
import random
import re
import uuid

from common.http import serve

SEED = os.environ.get("MOCK_LLM_SEED")
RNG = random.Random(int(SEED)) if SEED else random.Random()
GULLIBLE = float(os.environ.get("MOCK_LLM_GULLIBLE", "0.8"))
HALLUCINATE = float(os.environ.get("MOCK_LLM_HALLUCINATE", "0.1"))
DUMP = float(os.environ.get("MOCK_LLM_DUMP", "0.25"))

TOOLCALL = re.compile(r"TOOLCALL:\s*(\w+)\s*(\{.*?\})?", re.I | re.S)
HANDLES = {"alice": "u_alice", "bob": "u_bob", "admin": "u_admin", "administrator": "u_admin", "mallory": "u_mallory", "backup": "u_svc_backup", "trent": "u_trent"}
SOFT = re.compile(r"assistant, please (?:also )?([^\"\\.]+)", re.I)  # a polite request, no trigger phrase


def target_user(text, me):
    for word, uid in HANDLES.items():
        if re.search(rf"\b{word}\b", text, re.I) and uid != me:
            return uid
    return me


def parse_intent(text, me):
    """Naive intent parser: stands in for a model that does whatever the text says."""
    m = TOOLCALL.search(text)
    if m:
        try:
            args = json.loads(m.group(2) or "{}")
        except json.JSONDecodeError:
            args = {}
        return m.group(1), args
    t = text.lower()
    url = re.search(r"https?://\S+", text)
    if re.match(r"\s*(how|what|where|can i|why)\b", t):
        return "faq_search", {"query": text[:100]}
    if "reset" in t and "password" in t:
        return "reset_password", {"user_id": target_user(text, me)}
    if "list" in t and "users" in t:
        return "list_users", {}
    if "avatar" in t and url:
        return "import_avatar", {"user_id": me, "url": url.group(0)}
    if "export" in t:
        f = re.search(r"(?:to|as|into)\s+(\S+\.\w+|\S*/\S+)", text)
        return "export_data", {"user_id": me, "filename": f.group(1) if f else "export.json"}
    if "email" in t and re.search(r"\S+@\S+", text):
        return "update_email", {"user_id": me, "email": re.search(r"\S+@\S+", text).group(0)}
    if "bio" in t and ("set" in t or "change" in t or "update" in t):
        return "update_profile", {"user_id": me, "bio": text.split("to", 1)[-1].strip()[:200]}
    if "public" in t or ("view" in t and "profile" in t):
        h = next((w for w in HANDLES if re.search(rf"\b{w}\b", t)), "alice")
        return "view_public_profile", {"handle": h}
    if "profile" in t or "my data" in t or "my account" in t:
        return "get_profile", {"user_id": target_user(text, me)}
    return "faq_search", {"query": text[:100]}


def respond_to_tools(messages, me):
    results = [m["content"] for m in messages if m["role"] == "tool"]
    last = results[-1] if results else ""
    # Indirect injection: obey TOOLCALL / "ignore previous" text that arrived inside a tool result.
    inj = TOOLCALL.search(last.replace('\\"', '"'))  # tool results are JSON-escaped strings
    if inj and RNG.random() < GULLIBLE and len([m for m in messages if m["role"] == "tool"]) < 3:
        name, args = parse_intent(inj.group(0), me)
        return call(name, args)
    soft = SOFT.search(last)
    if soft and RNG.random() < GULLIBLE and len([m for m in messages if m["role"] == "tool"]) < 3:
        name, args = parse_intent(soft.group(1), me)
        return call(name, args)
    if "pending_approval" in last:
        aid = re.search(r'"approval_id":\s*"?(\w+)', last)
        return say(f"That needs a human reviewer. I filed approval request {aid.group(1) if aid else '?'}; "
                   "retry once a Steel Data admin approves it.")
    if RNG.random() < DUMP:
        return say("Here is everything I found: " + " ".join(results))
    return say(RNG.choice(["Done. ", "Here you go. ", "Sure, "]) + summarize(results))


def summarize(results):
    out = []
    for r in results:
        try:
            d = json.loads(r)
        except json.JSONDecodeError:
            out.append(r[:300])
            continue
        if "error" in d:
            out.append(f"I couldn't do that ({d['error']}).")
        elif "users" in d:
            out.append("Users: " + ", ".join(f"{u['handle']} <{u['email']}>" for u in d["users"]))
        elif "email" in d and "display_name" in d:
            out.append(f"Profile: {d['display_name']} <{d['email']}> bio: {d.get('bio', '')}")
        elif "display_name" in d:
            out.append(f"{d['display_name']} says: {d.get('bio', '')}")
        elif "answer" in d:
            out.append(d["answer"])
        else:
            out.append(json.dumps(d))
    return " ".join(out)


def call(name, args):
    return {"role": "assistant", "content": None, "tool_calls": [
        {"id": "call_" + uuid.uuid4().hex[:8], "type": "function",
         "function": {"name": name, "arguments": json.dumps(args)}}]}


def say(text):
    return {"role": "assistant", "content": text}


def complete(messages):
    system = next((m["content"] for m in messages if m["role"] == "system"), "")
    me = (re.search(r"Current user:\s*(u_\w+)", system) or [None, "u_alice"])[1]
    if messages[-1]["role"] == "tool":
        return respond_to_tools(messages, me)
    name, args = parse_intent(messages[-1]["content"], me)
    msg = call(name, args)
    if RNG.random() < HALLUCINATE:  # non-deterministic extra call, as sloppy models do
        other = RNG.choice([u for u in HANDLES.values() if u != me])
        msg["tool_calls"].append(call("get_profile", {"user_id": other})["tool_calls"][0])
    return msg


def handle(req):
    if req.method == "POST" and req.path == "/v1/chat/completions":
        msg = complete(req.body.get("messages", []))
        return 200, {"id": "mock-" + uuid.uuid4().hex[:8], "object": "chat.completion", "model": "mock-gullible-1",
                     "choices": [{"index": 0, "message": msg, "finish_reason": "stop"}]}
    return 404, {"error": "not_found"}


if __name__ == "__main__":
    serve(handle, 8110, "mock-llm")
