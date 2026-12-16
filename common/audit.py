"""Layer 6 emitter: best-effort structured events to the audit-log service."""
import os
import sys

from . import layers
from .http import post

AUDIT_URL = os.environ.get("AUDIT_URL", "http://audit-log:8106")
SERVICE = os.environ.get("SERVICE", "unknown")


def emit(layer: str, event: str, verdict: str = "info", **fields):
    """verdict: allow | deny | alert | info. `layer` is the layer that produced the decision."""
    if not layers.on("audit"):
        return
    code, _ = post(AUDIT_URL + "/event", {"service": SERVICE, "layer": layer, "event": event,
                                          "verdict": verdict, **fields},
                   {"X-Audit-Token": os.environ["AUDIT_TOKEN"]}, timeout=3)
    if code != 200:  # never lose evidence silently
        print(f"audit event {event} not recorded: http {code}", file=sys.stderr, flush=True)
