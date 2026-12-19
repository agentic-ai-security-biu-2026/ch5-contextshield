"""Layer toggles. DISABLE_LAYERS=auth,injection,... (or 'all') applies to every service;
DISABLE_LAYERS_LOCAL lets one service turn a layer off on its own (independence demos).

The live arena (sim/) can also change them without restarting anything: it writes RUNTIME_FILE on the host, which
compose mounts read-only into every service that enforces a layer (STEEL_RUNTIME_DIR). It is read again whenever it
changes, so a toggle applies to the next request. Nothing inside a container can write it. Without STEEL_RUNTIME_DIR
the mount is an empty directory and only the environment counts (run.sh, the evidence matrix)."""
import json
import os
import sys

LAYERS = ("auth", "injection", "network", "sandbox", "output", "audit", "approval")  # the one ordered list
ALL = set(LAYERS)
RUNTIME_FILE = os.environ.get("RUNTIME_FILE", "/run/steel/stack.json")
_cache = {"key": None, "data": {}}


def runtime() -> dict:
    """The arena's current settings ({} when there is no file). An unreadable file counts as no file: every
    layer stays on, so a half-written or broken file can only fail closed."""
    try:
        st = os.stat(RUNTIME_FILE)
    except OSError:
        return {}
    key = (st.st_mtime_ns, st.st_size)
    if _cache["key"] != key:
        try:
            with open(RUNTIME_FILE, encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict) or not isinstance(data.get("disabled", []), list):
                raise ValueError("unexpected shape")
        except (OSError, ValueError) as e:
            print(f"ignoring {RUNTIME_FILE}: {e!r}", file=sys.stderr, flush=True)
            data = {}
        _cache.update(key=key, data=data)
    return _cache["data"]


def disabled() -> set:
    raw = os.environ.get("DISABLE_LAYERS", "") + "," + os.environ.get("DISABLE_LAYERS_LOCAL", "")
    s = {x.strip() for x in raw.split(",") if x.strip()} | {str(x) for x in runtime().get("disabled", [])}
    return set(ALL) if "all" in s else s & ALL


def on(layer: str) -> bool:
    return layer not in disabled()
