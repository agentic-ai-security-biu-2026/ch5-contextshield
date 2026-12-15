"""Signed request envelope + user session tokens (layer 1: identity).

The input guard signs an envelope after verifying the user; every downstream
sub-agent re-verifies it, so a forged identity fails even if the guard is off.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

from . import layers

ENV_KEY = os.environ.get("ENVELOPE_KEY", "dev-envelope-key").encode()
SESSION_KEY = os.environ.get("SESSION_KEY", "dev-session-key").encode()


def _mac(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def sign(env: dict) -> tuple[dict, str]:
    env = {**env, "ts": int(time.time()), "nonce": secrets.token_hex(6)}
    return env, _mac(ENV_KEY, json.dumps(env, sort_keys=True).encode())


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
    if not isinstance(env, dict) or not sig:
        return False, "missing_envelope"
    if not hmac.compare_digest(_mac(ENV_KEY, json.dumps(env, sort_keys=True).encode()), str(sig)):
        return False, "bad_signature"
    if abs(time.time() - env.get("ts", 0)) > max_age:
        return False, "expired"
    if max_uses is not None and not _spend(env.get("nonce"), max_uses):
        return False, "replay_budget_exceeded"
    return True, "ok"


def mint_session(user_id, role, email, ttl=3600) -> str:
    payload = base64.urlsafe_b64encode(json.dumps(
        {"user_id": user_id, "role": role, "email": email, "exp": int(time.time()) + ttl}).encode()).decode()
    return payload + "." + _mac(SESSION_KEY, payload.encode())


def verify_session(token: str):
    try:
        payload, mac = token.rsplit(".", 1)
        if not hmac.compare_digest(_mac(SESSION_KEY, payload.encode()), mac):
            return None
        data = json.loads(base64.urlsafe_b64decode(payload))
        return data if data["exp"] > time.time() else None
    except Exception:
        return None
