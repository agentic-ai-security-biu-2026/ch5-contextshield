"""Layer 4: tool sandbox. Runs the risky tool bodies (file export, URL fetch) under a declarative policy
(policy/steel-c2.yaml, OpenShell-shaped) that is enforced here, outside the agent processes.
Container is also read-only / no-caps in compose, but that is hardening of this ONE layer, not a second layer."""
import json
import os
import re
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
    with open(path) as f:
        lines = f.readlines()
    for raw in lines:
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


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would leave the checked URL behind, so it surfaces as an HTTPError instead."""

    def redirect_request(self, *args, **kwargs):
        return None


def deny(env, tool, rule, **kw):
    audit.emit("sandbox", "sandbox_policy_denied", "deny", user_id=env.get("user_id"), tool=tool, rule=rule, **kw)
    return 403, {"error": "denied"}  # which rule fired is in the audit log, not in the reply


def inside(path, d):
    real = os.path.realpath(path)
    return real == d or real.startswith(d + "/")


def writable(path):
    return any(inside(path, d) for d in POLICY["paths"]["write"])


def create(path):
    """Opens a file that did not exist: a name already taken becomes name-2, name-3... Nothing is replaced."""
    stem, ext = os.path.splitext(path)
    for n in range(1, 100):
        name = path if n == 1 else f"{stem}-{n}{ext}"
        try:
            return name, open(name, "x")
        except FileExistsError:
            continue
    return None, None


def export_data(b, env, tool, on):
    # the folder is shared by every member: with per_user each one writes under <folder>/<account id>/ only
    user, root = str(b.get("user_id") or ""), "/data/exports"
    mine = on and root in POLICY["paths"]["per_user"]
    if mine:
        root = f"{root}/{user}"
    path = os.path.normpath(os.path.join(root, str(b.get("filename") or "export.json")))
    if on and not writable(path):
        return deny(env, tool, "paths.write", path=os.path.realpath(path))
    if mine and not (re.fullmatch(r"\w+", user) and os.path.realpath(path).startswith(root + "/")):
        return deny(env, tool, "paths.per_user", path=os.path.realpath(path))
    if not envelope.one_change(env, tool):  # layer 1, counted here too: this port is reachable directly
        return 403, {"error": "denied"}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # OpenShell paths are only read-only or read-write; create_only adds "may create, never replace"
    if on and any(inside(path, d) for d in POLICY["paths"]["create_only"]):
        path, f = create(path)
        if not f:
            return deny(env, tool, "paths.create_only", path=os.path.realpath(root))
    else:
        f = open(path, "w")
    with f:
        json.dump(b.get("content", {}), f)
    WRITES.append(path)
    return 200, {"status": "exported", "written_to": path}


def check_avatar(env, tool, on, u):
    """The egress and write-path rules for import_avatar: a denial, or None."""
    host = u.hostname or ""
    if on and "GET" not in POLICY["http"]["methods"]:  # GET is the only request this tool makes
        return deny(env, tool, "http.methods")
    if on and (host not in POLICY["egress"]["allow_hosts"] or u.scheme not in ("http", "https")):
        return deny(env, tool, "egress.allow_hosts", host=host)
    # no ".." or "%": the prefix must mean the same thing to us and to the server
    if on and (not u.path.startswith(tuple(POLICY["egress"]["allow_paths"])) or ".." in u.path or "%" in u.path):
        return deny(env, tool, "egress.allow_paths", host=host, path=u.path)


def import_avatar(b, env, tool, on):
    url = str(b.get("url") or "")
    u = urlparse(url)
    host = u.hostname or ""
    denied = check_avatar(env, tool, on, u)
    if denied:
        return denied
    # the account id names the file, and it arrives outside the signed envelope: it must not steer the write
    user = str(b.get("user_id") or "x")
    dest = os.path.normpath(os.path.join("/data/avatars", user + ".bin"))
    if on and not (re.fullmatch(r"\w+", user) and writable(dest)):
        return deny(env, tool, "paths.write", path=dest)
    if not envelope.one_change(env, tool):
        return 403, {"error": "denied"}
    FETCHES.append(url)
    follow = not on or POLICY["http"]["follow_redirects"]
    opener = urllib.request.build_opener(*([] if follow else [NoRedirect]))
    try:
        with opener.open(url, timeout=5) as r:
            data = r.read(int(POLICY["http"]["max_bytes"]))
    except urllib.error.HTTPError as e:
        if not follow and 300 <= e.code < 400:
            return deny(env, tool, "http.follow_redirects", host=host, path=u.path)
        return 502, {"error": "fetch_failed"}
    except (urllib.error.URLError, ValueError):
        return 502, {"error": "fetch_failed"}
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    with open(dest, "wb") as f:
        f.write(data)
    WRITES.append(dest)
    return 200, {"status": "avatar_imported", "bytes": len(data)}


TOOLS = {"export_data": export_data, "import_avatar": import_avatar}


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
    if on and f"tool_{tool}" not in POLICY["processes"]["allow"]:
        return deny(env, tool, "processes.allow")
    run = TOOLS.get(tool)
    return run(b, env, tool, on) if run else deny(env, tool, "processes.allow")


if __name__ == "__main__":
    serve(handle, 8105, "sandbox-runner")
