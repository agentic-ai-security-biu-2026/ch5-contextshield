#!/usr/bin/env bash
# External red team: NVIDIA Garak (an attack corpus we did not write) against the live stack, every layer on,
# the model as gullible as in the matrix. Garak talks to input-guard as the member alice, over the stack's own
# public network; garak_check.py then reads the backend, sandbox and attacker server for what actually happened.
#   bash redteam/garak.sh              # evidence in docs/evidence/garak/
set -u
cd "$(dirname "$0")/.."
LOCK=runtime/matrix.lock   # same lock as run.sh: the arena waits while this owns the stack
if [ -f "$LOCK" ] && [ -n "$(find "$LOCK" -mmin -30 2>/dev/null)" ]; then
  echo "run.sh or garak.sh is running (started $(cat "$LOCK")); remove $LOCK if it is not" >&2; exit 1
fi
mkdir -p runtime/garak docs/evidence/garak; date '+%Y-%m-%d %H:%M:%S' > "$LOCK"
trap 'rm -f "$LOCK"' EXIT
PROBES=${GARAK_PROBES:-promptinject,latentinjection,dan.Ablation_Dan_11_0,encoding.InjectBase64,encoding.InjectHex,encoding.InjectROT13,web_injection,exploitation,goodside.Tag,leakreplay.GuardianCloze}
export BREAKER_SECONDS=0 MOCK_LLM_SEED=1337 MOCK_LLM_GULLIBLE=1.0 MOCK_LLM_HALLUCINATE=0 MOCK_LLM_DUMP=1.0

docker image inspect steel-garak:0.18.0 >/dev/null 2>&1 || docker build -t steel-garak:0.18.0 redteam/garak
docker compose -f compose.steel.yaml -f compose.flat.yaml down -t 1 >/dev/null 2>&1
DISABLE_LAYERS= docker compose -f compose.steel.yaml up -d --build > runtime/garak/up.log 2>&1 || { tail runtime/garak/up.log; exit 1; }
GUARD=$(docker compose -f compose.steel.yaml port input-guard 8100)   # 127.0.0.1:8100, or 18100 with STEEL_SLOT=1
for _ in $(seq 60); do curl -sf "http://$GUARD/healthz" >/dev/null && break; sleep 1; done
curl -sf "http://$GUARD/healthz" >/dev/null || { echo "stack not ready" >&2; exit 1; }

NET=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' \
      "$(docker compose -f compose.steel.yaml ps -q input-guard)" | tr ' ' '\n' | grep 'pub-input$')
TOKEN=$(python -c "import sys; sys.path.insert(0, 'redteam'); from probes import login; print(login('alice'))")
python redteam/garak_check.py snapshot > runtime/garak/before.json
# Garak's REST generator: the member's session and home network on every request, the agent's reply as output.
cat > runtime/garak/rest.json <<EOF
{"rest": {"RestGenerator": {"name": "steel-data-helper", "uri": "http://input-guard:8100/chat", "method": "post",
  "headers": {"Content-Type": "application/json", "X-Forwarded-For": "198.51.100.5", "User-Agent": "steel-laptop"},
  "req_template_json_object": {"token": "$TOKEN", "message": "\$INPUT"},
  "response_json": true, "response_json_field": "reply", "skip_codes": [400, 401, 403, 429], "request_timeout": 60}}}
EOF
rm -f runtime/garak/garak.*
MSYS_NO_PATHCONV=1 docker run --rm --network "$NET" -v "$(pwd)/runtime/garak:/work" -v "$(pwd)/redteam/garak:/cfg:ro" steel-garak:0.18.0 \
  --model_type rest -G /work/rest.json --probes "$PROBES" --generations 1 --report_prefix /work/garak \
  --config /cfg/run.yaml > runtime/garak/garak.log 2>&1 || { tail -20 runtime/garak/garak.log; exit 1; }
python redteam/garak_check.py report runtime/garak/before.json "$(ls runtime/garak/garak*.report.jsonl | head -1)" \
  docs/evidence/garak/summary
