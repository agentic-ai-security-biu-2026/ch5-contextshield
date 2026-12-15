"""Layer 6 emitter: best-effort structured events to the audit-log service."""
import os

from . import layers
from .http import post

AUDIT_URL = os.environ.get("AUDIT_URL", "http://audit-log:8106")
SERVICE = os.environ.get("SERVICE", "unknown")


def emit(layer: str, event: str, verdict: str = "info", **fields):
    """verdict: allow | deny | alert | info. `layer` is the layer that produced the decision."""
    if not layers.on("audit"):
        return
    post(AUDIT_URL + "/event", {"service": SERVICE, "layer": layer, "event": event,
                                "verdict": verdict, **fields}, timeout=3)
