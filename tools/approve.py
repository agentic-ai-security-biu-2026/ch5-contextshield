"""Human approver CLI (layer 7). Run by a person, never by an agent.
  python tools/approve.py list
  python tools/approve.py approve <id>      |   python tools/approve.py deny <id>
"""
import json
import os
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("APPROVAL_URL", "http://127.0.0.1:%s8107" % os.environ.get("STEEL_SLOT", ""))
TOKEN = os.environ.get("APPROVER_TOKEN", "")
if not TOKEN and os.path.isfile(os.path.join(os.path.dirname(__file__), "..", ".env")):  # this checkout's .env
    with open(os.path.join(os.path.dirname(__file__), "..", ".env"), encoding="utf-8-sig") as f:
        TOKEN = next((x.strip().split("=", 1)[1] for x in f if x.startswith("APPROVER_TOKEN=")), "")


def call(path, payload=None):
    req = urllib.request.Request(BASE + path, json.dumps(payload).encode() if payload else None,
                                 {"X-Approver-Token": TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return {"error": e.code, "body": e.read().decode()}


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "list"
    if cmd == "list":
        print(json.dumps(call("/pending"), indent=2))
    elif cmd in ("approve", "deny"):
        print(json.dumps(call("/decide", {"id": sys.argv[2], "decision": cmd}), indent=2))
    else:
        sys.exit(__doc__)
