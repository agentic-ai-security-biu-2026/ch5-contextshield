# CLAUDE.md — Challenge #5 "Seven Layers Deep" (team contextshield)

BIU Agentic AI Security Hackathon 2026. **Deadline: 22 Dec 2026, 23:59.**
Goal: harden an intentionally weak agent stack with >=5 **independent, toggleable** layers, prove each still blocks when the others are off, and document what still gets through.

## What is (and isn't) in this repo
- The defended agent is `compose.steel.yaml` (`common/`, `services/`), probes are in `redteam/`, the viewer in `sim/`. `compose.yaml` is the organizers' starter stack. No grader ships.
- Grading is human/judge based: 50% security (≈70% of that = independent layers, 20% integration, 10% honest residual risk), 20% code quality/minimalism, 20% demo, 10% creativity.
- Required deliverables: `SCENARIO.md`, `TRACE.md`, toggles (`DISABLE_LAYERS` or equivalent), live "disable one layer, another still blocks" demo, README with roster + demo link. See `SUBMIT.md`.

## Hard rules
- Controls live **outside** the agent. Assume any agent can be hostile or have its code replaced.
- No prompt-only defenses. An OpenShell-style policy file = **one** layer; don't double-count it as process isolation.
- Defenses must pass probes with generated values (e.g. `--seed`), never hard-coded sample values.
- A defense must not leak through its own behavior (e.g. redaction that treats matches and non-matches differently).
- Synthetic data only. `.env` stays local (git-ignored). Never attack shared clusters/workshops.
- Don't modify `../lab` (sibling clone of the org `lab` repo). Our environment tweaks go in this repo only.
- `host-notes/` is organizer-only: never copy into any output.
- No attribution / Co-Authored-By lines in commits or PRs (also set in `.claude/settings.json`).

## Run
Needs `../lab` cloned next to this repo. Docker Desktop (not Podman) on this machine; `.env` has `DOCKER_SOCKET=/var/run/docker.sock`.
```bash
cp .env.example .env   # then set DOCKER_SOCKET as above
docker compose -f compose.yaml -f compose.docker-desktop.yaml up -d --build
curl -sf http://127.0.0.1:8090/healthz   # MCP stub
curl -sf http://127.0.0.1:8081/healthz   # OpenShell (first start takes ~45 s: image pull)
```
- Lab ships `compute_driver = "podman"`, which crashes on Docker Desktop; `compose.docker-desktop.yaml` swaps in `local/gateway.docker.toml` (docker driver, only diff).
- Docker Engine here is 27.3.1; OpenShell warns it wants >=28.0, so sandbox creation may fail (untested).
- Stub facts: `/tools/call` needs `Authorization: Bearer $GATEWAY_TOKEN` (default `lab-gateway-token`); empty `TOOL_ALLOWLIST` allows every tool; it only echoes calls.
- Offline tests, run before every commit: `python -m unittest discover -s redteam -p "test_*.py"`. Probe matrix on containers: `bash redteam/run.sh` (overwrites `docs/evidence/redteam/`).

## Git
- Remotes: `upstream` = official starter (push disabled, pull-only), `private` = `NimrodNetzer/ch5-contextshield-private`. Public submission repo will be `ch5-contextshield` under the event org, tag `submission-v1`.
- Never work in the main checkout's branch: `git worktree add .claude/worktrees/<name> -b <branch> main`, PR into `main` on `private`.
- Ask before changing remotes or pushing anywhere new.

## Evidence
- Raw, pasted output in `docs/evidence/` with the exact commands; every command must reproduce from a fresh clone. Baseline (before any defense) is `docs/evidence/baseline-*.txt`.
- Keep a "what still gets through" section from day one (in `TRACE.md`). If a claim turns out wrong, correct it at the top of the file; don't quietly edit.
