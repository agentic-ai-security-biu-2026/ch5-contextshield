"""Layer toggles. DISABLE_LAYERS=auth,injection,... (or 'all') applies to every service;
DISABLE_LAYERS_LOCAL lets one service turn a layer off on its own (independence demos)."""
import os

ALL = {"auth", "injection", "network", "sandbox", "output", "audit", "approval"}


def disabled() -> set:
    raw = os.environ.get("DISABLE_LAYERS", "") + "," + os.environ.get("DISABLE_LAYERS_LOCAL", "")
    s = {x.strip() for x in raw.split(",") if x.strip()}
    return set(ALL) if "all" in s else s


def on(layer: str) -> bool:
    return layer not in disabled()
