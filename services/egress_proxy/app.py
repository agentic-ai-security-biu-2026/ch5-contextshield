"""Layer 3 (network), second enforcement point: the only way out of the tool sandbox. A forward proxy that
lets a request through only to an enumerated destination (host:port, default deny), one hop at a time: it never
follows a redirect, so the next hop is checked again. Independent of layer 4: another process with its own list,
and the sandbox has no network route to the attacker's host other than through here (compose.steel.yaml)."""
import json
import os
import signal
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from common import audit, layers

ALLOW = {x.strip() for x in os.environ.get("EGRESS_ALLOW", "").split(",") if x.strip()}
MAX_BYTES = 1048576


def allowed(url):
    """The destination of one hop, and whether it may be forwarded."""
    u = urlparse(url)
    dest = f"{u.hostname}:{u.port or 80}"
    return dest, not layers.on("network") or (u.scheme == "http" and dest in ALLOW)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect, urllib.request.ProxyHandler({}))  # never chain to another proxy


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        return

    def reply(self, code, body=b"", ctype="text/plain", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            return self.reply(200, json.dumps({"ok": True, "service": "egress-proxy", "rev": layers.runtime().get("rev")}).encode(),
                              "application/json")
        dest, ok = allowed(self.path)
        if not ok:
            audit.emit("network", "egress_denied", "deny", dest=dest, path=urlparse(self.path).path)
            return self.reply(403, b"egress denied")
        try:
            with OPENER.open(self.path, timeout=5) as r:
                return self.reply(r.status, r.read(MAX_BYTES), r.headers.get("Content-Type", "application/octet-stream"))
        except urllib.error.HTTPError as e:  # a redirect comes back as it is: the client asks again, we check again
            loc = e.headers.get("Location")
            return self.reply(e.code, e.read(MAX_BYTES), extra=[("Location", loc)] if loc else ())
        except (urllib.error.URLError, ValueError, OSError):
            return self.reply(502, b"unreachable")

    def refuse(self):  # no tunnels (CONNECT) and no writes: the only tool behind this proxy downloads
        audit.emit("network", "egress_denied", "deny", dest=self.path, method=self.command)
        self.reply(405 if self.command != "CONNECT" else 403, b"egress denied")

    do_CONNECT = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = refuse


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print("[egress-proxy] listening on :8111", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8111), H).serve_forever()
