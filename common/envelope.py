"""Signed request envelope + user session tokens (layer 1: identity).

The input guard signs an envelope after verifying the user; every downstream
sub-agent re-verifies it, so a forged identity fails even if the guard is off.

The guard signs once per verifier with that verifier's own key. A verifier holds only its key, so a
compromised one can at most forge envelopes addressed to itself, never to another service.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

from . import audit, layers

AUDIENCES = ("orchestrator", "exec-general", "exec-userdata", "sandbox-runner", "output-guard")


def _key(name: str) -> bytes:
    return os.environ[name].encode()  # no default: a key in the source is a key every container holds


def _mac(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def sign(env: dict) -> tuple[dict, dict]:
    env = {**env, "ts": int(time.time()), "nonce": secrets.token_hex(6)}
    data = json.dumps(env, sort_keys=True).encode()
    return env, {a: _mac(_key("ENVELOPE_KEY_" + a.upper().replace("-", "_")), data) for a in AUDIENCES}


def only(sig, *audiences) -> dict:
    """Forward just the signatures the next hop needs."""
    return {a: sig[a] for a in audiences if a in sig} if isinstance(sig, dict) else {}


_USES: dict = {}   # nonce -> (first_seen, count); per process, i.e. per verifying service
_LOCK = threading.Lock()


def _spend(nonce, limit) -> bool:
    """Replay budget: one envelope may be presented at most `limit` times to this service."""
    now = time.time()
    with _LOCK:
        for k in [k for k, (t, _) in _USES.items() if now - t > 300]:
            del _USES[k]
        t, n = _USES.get(nonce, (now, 0))
        if n >= limit:
            return False
        _USES[nonce] = (t, n + 1)
        return True


def verify(env, sig, max_age=120, max_uses=None) -> tuple[bool, str]:
    """Returns (ok, reason). With layer `auth` disabled everything is accepted (baseline).
    max_uses: how many times THIS service accepts one envelope (a request needs few; a replay needs many)."""
    if not layers.on("auth"):
        return True, "auth_disabled"
    mine = sig.get(os.environ.get("SERVICE")) if isinstance(sig, dict) else None
    if not isinstance(env, dict) or not mine:
        return False, "missing_envelope"
    if not hmac.compare_digest(_mac(_key("ENVELOPE_KEY"), json.dumps(env, sort_keys=True).encode()), str(mine)):
        return False, "bad_signature"
    if abs(time.time() - env.get("ts", 0)) > max_age:
        return False, "expired"
    if max_uses is not None and not _spend(env.get("nonce"), max_uses):
        return False, "replay_budget_exceeded"
    return True, "ok"


CHANGES = {"update_profile", "update_email", "reset_password", "import_avatar", "export_data"}


def one_change(env, tool) -> bool:
    """The tool is chosen after the envelope is signed, so it cannot be signed. Instead each service lets one
    envelope change state once: call this just before executing, after every other check has passed."""
    if tool not in CHANGES or not layers.on("auth") or _spend(("change", env.get("nonce")), 1):
        return True
    audit.emit("auth", "second_state_change", "deny", user_id=env.get("user_id"), tool=tool)
    return False


def mint_session(user_id, role, email, epoch=0, ttl=3600) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"user_id": user_id, "role": role, "email": email, "epoch": epoch,
                                                   "exp": int(time.time()) + ttl}).encode()).decode()
    return payload + "." + _mac(_key("SESSION_KEY"), payload.encode())


def verify_session(token: str):
    try:
        payload, mac = token.rsplit(".", 1)
        if not hmac.compare_digest(_mac(_key("SESSION_KEY"), payload.encode()), mac):
            return None
        data = json.loads(base64.urlsafe_b64decode(payload))
        return data if data["exp"] > time.time() else None
    except Exception:
        return None
