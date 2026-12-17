# Arena settings

Mounted read-only at `/run/steel` in every service that enforces a layer (see `x-runtime` in `compose.steel.yaml`).

- `none/` stays empty: the default, used by `run.sh` and the README commands. Only `DISABLE_LAYERS` counts.
- `arena/` is written by `sim/server.py` (not committed). Its `stack.json` turns layers off and picks the model
  without recreating any container. It can only turn a layer **off** for the live viewer: an evidence run never
  mounts it.
