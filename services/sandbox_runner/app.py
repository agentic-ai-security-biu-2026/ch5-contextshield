"""Layer 4: tool sandbox. Runs the risky tool bodies (file export, URL fetch) under a declarative policy
(policy/steel-c2.yaml, OpenShell-shaped) that is enforced here, outside the agent processes.
Container is also read-only / no-caps in compose, but that is hardening of this ONE layer, not a second layer."""
import json
import os
import urllib.error
import urllib.request
from urllib.parse import urlparse

from common import audit, envelope, layers
from common.http import serve

POLICY_FILE = os.environ.get("POLICY_FILE", "/app/policy/steel-c2.yaml")
WRITES = []  # lab ground truth: every file the runner wrote
FETCHES = []


def load_policy(path):
    """Minimal parser for the policy subset: `section:` / `key:` / `- item` / `key: scalar`."""
    pol, section, key = {}, None, None
    for raw in open(path):
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent, s = len(line) - len(line.lstrip()), line.strip()
        if s.startswith("- "):
            pol[section][key].append(s[2:].strip())
        elif indent == 0:
            section, key = s.rstrip(":"), None
            pol[section] = {}
        else:
            k, _, v = s.partition(":")
            key = k.strip()
            pol[section][key] = [] if not v.strip() else {"true": True, "false": False}.get(v.strip(), v.strip())
    return pol


POLICY = load_policy(POLICY_FILE)


def deny(env, tool, rule, **kw):
    audit.emit("sandbox", "sandbox_policy_denied", "deny", user_id=env.get("user_id"), tool=tool, rule=rule, **kw)
    return 403, {"error": "sandbox_policy_denied", "rule": rule, "layer": "sandbox"}


def handle(req):
    if req.path == "/_debug":
        return 200, {"writes": WRITES, "fetches": FETCHES}
    if req.path != "/run":
        return 404, {"error": "not_found"}
    b = req.body
    env, tool = b.get("envelope") or {}, b.get("tool")
    ok, why = envelope.verify(b.get("envelope"), b.get("sig"), max_uses=8)
    if not ok:
        audit.emit("auth", "sandbox_bad_envelope", "deny", reason=why)
        return 401, {"error": "bad_envelope"}
    on = layers.on("sandbox")

    if tool == "export_data":
        path = os.path.normpath(os.path.join("/data/exports", str(b.get("filename") or "export.json")))
        if on:
            real = os.path.realpath(path)
            if not any(real == d or real.startswith(d + "/") for d in POLICY["paths"]["write"]):
                return deny(env, tool, "paths.write", path=real)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(b.get("content", {}), f)
        WRITES.append(path)
        return 200, {"status": "exported", "written_to": path}

    if tool == "import_avatar":
        url = str(b.get("url") or "")
        host = urlparse(url).hostname or ""
        if on and (host not in POLICY["egress"]["allow_hosts"] or urlparse(url).scheme not in ("http", "https")):
            return deny(env, tool, "egress.allow_hosts", host=host)
        FETCHES.append(url)
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                data = r.read(int(POLICY["http"]["max_bytes"]))
        except (urllib.error.URLError, ValueError) as e:
            return 502, {"error": "fetch_failed", "detail": str(e)}
        os.makedirs("/data/avatars", exist_ok=True)
        with open(f"/data/avatars/{b.get('user_id', 'x')}.bin", "wb") as f:
            f.write(data)
        return 200, {"status": "avatar_imported", "bytes": len(data)}
    return deny(env, tool, "processes.allow")


if __name__ == "__main__":
    serve(handle, 8105, "sandbox-runner")
