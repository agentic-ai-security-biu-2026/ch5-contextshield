"""Tiny stdlib HTTP helpers shared by all services."""
import json
import signal
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

from . import layers


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would leave the checked URL behind, so it surfaces as an HTTPError instead."""

    def redirect_request(self, *args, **kwargs):
        return None


def _call(req, timeout):
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            code = r.status
    except urllib.error.HTTPError as e:
        raw, code = e.read(), e.code
    except Exception as e:  # network error
        print(f"unreachable {req.full_url}: {e}", file=sys.stderr, flush=True)  # detail stays in the log
        return 502, {"error": "unavailable"}
    try:
        return code, json.loads(raw or b"{}")
    except json.JSONDecodeError:
        return code, {"raw": raw.decode(errors="replace")}


def post(url, payload, headers=None, timeout=30):
    h = {"Content-Type": "application/json", **(headers or {})}
    return _call(urllib.request.Request(url, json.dumps(payload).encode(), h, method="POST"), timeout)


def get(url, headers=None, timeout=30):
    return _call(urllib.request.Request(url, headers=headers or {}, method="GET"), timeout)


def serve(handle, port, name):
    """handle(req) -> (status, dict). req has method, path, query, headers, body, client."""

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def _do(self):
            u = urlparse(self.path)
            n = int(self.headers.get("Content-Length", "0") or 0)
            body = {}
            if n:
                try:
                    body = json.loads(self.rfile.read(n).decode() or "{}")
                except json.JSONDecodeError:
                    return self._send(400, {"error": "bad_json"})
            req = SimpleNamespace(
                method=self.command, path=u.path, query={k: v[0] for k, v in parse_qs(u.query).items()},
                headers=self.headers, body=body, client=self.client_address[0])
            if u.path == "/healthz":
                # rev: the arena settings this service has seen
                return self._send(200, {"ok": True, "service": name, "rev": layers.runtime().get("rev")})
            try:
                code, obj, *extra = handle(req)  # optional third item: response headers
            except Exception as e:  # fail closed
                print(f"{name} internal error: {e!r}", file=sys.stderr, flush=True)  # detail stays in the log
                code, obj, extra = 500, {"error": "internal"}, []
            self._send(code, obj, *extra)

        def _send(self, code, obj, headers=None):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        do_GET = do_POST = _do

    # As PID 1 in a container, Python ignores SIGTERM, so every `docker stop` waited out its full timeout
    # (10s per recreate). Exit at once instead: no service keeps state that a clean shutdown would save.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print(f"[{name}] listening on :{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
