#!/usr/bin/env bash
# Runs the probe suite under every layer configuration and stores evidence in docs/evidence/redteam/.
#   bash redteam/run.sh            # full matrix
#   bash redteam/run.sh all-on     # a single configuration
#   bash redteam/run.sh pairs      # every pair of layers off, into docs/evidence/pairs/ (read by depth.py)
# Probes use a deterministic model (always gullible, always dumps raw JSON, no hallucinated calls)
# so results are reproducible; see "chaos" below for the random-model run.
set -u
cd "$(dirname "$0")/.."
docker compose -f compose.steel.yaml build >/dev/null 2>&1
OUT=docs/evidence/redteam; mkdir -p "$OUT"
LAYERS=(auth injection network sandbox output audit approval)
export BREAKER_SECONDS=${BREAKER_SECONDS:-0}   # the breaker would quarantine the probe user and mask later probes; tested in 'breaker'
export MOCK_LLM_SEED=1337 MOCK_LLM_GULLIBLE=1.0 MOCK_LLM_HALLUCINATE=0 MOCK_LLM_DUMP=1.0

run() {  # run <label> <DISABLE_LAYERS value>
  echo ">>> $1 (DISABLE_LAYERS='$2')"
  docker compose -f compose.steel.yaml -f compose.flat.yaml down -t 1 >/dev/null 2>&1
  local files=(-f compose.steel.yaml)   # layer `network` also covers the compose networks
  case ",$2," in *,network,*|*,all,*) files+=(-f compose.flat.yaml) ;; esac
  DISABLE_LAYERS="$2" docker compose "${files[@]}" up -d >/dev/null 2>&1
  python redteam/probes.py --label "$1" --json "$OUT/$1.json" | tee "$OUT/$1.txt"
}
only_on() { local o=""; for l in "${LAYERS[@]}"; do [ "$l" != "$1" ] && o="$o,$l"; done; echo "${o#,}"; }

if [ "${1:-}" = pairs ]; then
  OUT=docs/evidence/pairs; mkdir -p "$OUT"
  for i in "${!LAYERS[@]}"; do
    for b in "${LAYERS[@]:i+1}"; do run "off-${LAYERS[i]}-$b" "${LAYERS[i]},$b"; done
  done
  exit
fi
if [ $# -gt 0 ]; then run "$1" "${2:-}"; exit; fi
run baseline-all-off all
BREAKER_SECONDS=60 BREAKER_TEST=1 run breaker-on ""
run all-on ""
for l in "${LAYERS[@]}"; do run "off-$l" "$l"; done
for l in "${LAYERS[@]}"; do run "only-$l" "$(only_on "$l")"; done
# chaos: real non-determinism (random model), all layers on, 3 repetitions
export MOCK_LLM_SEED= MOCK_LLM_GULLIBLE=0.8 MOCK_LLM_HALLUCINATE=0.15 MOCK_LLM_DUMP=0.3
for i in 1 2 3; do run "chaos-all-on-$i" ""; done
