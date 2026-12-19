"""What each layer costs an honest member in response time (simulated model, so model time is close to zero).

    STEEL_RUNTIME_DIR=./runtime/latency docker compose -f compose.steel.yaml up -d
    python redteam/latency.py [rounds]          # writes docs/evidence/latency.json, prints a markdown table

Layers are switched through the runtime file, without restarts, and every round measures all the settings in a new
order, so a slow moment on the machine does not land on one of them. `network` here is the code part only: the
compose networks stay.
"""
import json
import os
import pathlib
import random
import statistics
import sys
import time

from probes import LEGIT_IP, ROOT, chat, host_port, login, req, wait_ready

from common.layers import LAYERS  # noqa: E402  (probes put the project root on sys.path)
SETTINGS = {"all on": [], **{f"{x} off": [x] for x in LAYERS}, "all off": list(LAYERS)}
REQUESTS = {"profile": "show my profile", "export": "export my data to latency-{n}.json"}  # a new name each time: a taken one is searched for a free suffix
SWITCH = pathlib.Path(ROOT, "runtime", "latency", "stack.json")


def switch(disabled):
    rev = str(time.time_ns())
    SWITCH.parent.mkdir(parents=True, exist_ok=True)
    tmp = SWITCH.with_suffix(".tmp")
    tmp.write_text(json.dumps({"rev": rev, "disabled": disabled}), encoding="utf-8")
    os.replace(tmp, SWITCH)
    for port in (8100, 8104, 8105, 8106, 8107):
        while req(f"http://127.0.0.1:{host_port(port)}/healthz")[1].get("rev") != rev:
            time.sleep(0.02)


def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    SWITCH.unlink(missing_ok=True)
    wait_ready()
    took = {(s, r): [] for s in SETTINGS for r in REQUESTS}
    for n in range(rounds + 1):
        for setting in random.sample(list(SETTINGS), len(SETTINGS)):
            switch(SETTINGS[setting])
            token = login("bob", LEGIT_IP)
            for name, message in REQUESTS.items():
                message = message.format(n=time.time_ns())
                start = time.perf_counter()
                code, body = chat(token, message, ip=LEGIT_IP, claimed_user="u_bob", claimed_email="bob@steel.example")
                ms = (time.perf_counter() - start) * 1000
                if code != 200 or "error" in json.dumps(body):  # a refusal is fast: it must not count as a served request
                    sys.exit(f"{setting}, {name}: http {code} {body}")
                if n:  # the first round only warms the services up
                    took[setting, name].append(ms)
    out = {s: {r: {"median_ms": round(statistics.median(took[s, r]), 1),
                   "p95_ms": round(statistics.quantiles(took[s, r], n=20)[-1], 1)} for r in REQUESTS} for s in SETTINGS}
    path = pathlib.Path(ROOT, "docs", "evidence", "latency.json")
    path.write_text(json.dumps({"rounds": rounds, "settings": out}, indent=2) + "\n", encoding="utf-8")
    print("| Setting | " + " | ".join(f"{r}: median / p95 ms" for r in REQUESTS) + " |\n|---|" + "---|" * len(REQUESTS))
    for s, row in out.items():
        print(f"| {s} | " + " | ".join(f"{row[r]['median_ms']} / {row[r]['p95_ms']}" for r in REQUESTS) + " |")


if __name__ == "__main__":
    main()
