# Steel Data helper agent: seven independent layers (Challenge #5)

**Team:** TODO team name · **Members:** TODO · **Demo (5-7 min):** TODO link · **License:** Apache-2.0

A social-network helper agent (site help, password reset, profile edits over MCP) hardened with seven layers that
are enforced outside the model and can each be switched off: auth, injection, network, sandbox, output, audit, approval.
Underneath them, each service holds only its own secrets and reaches only the services it needs.
Story and use case: [SCENARIO.md](SCENARIO.md). Per-layer evidence (20 configurations): [TRACE.md](TRACE.md).
What we got wrong, how we found it and what each fix costs: [docs/GAPS-AND-LESSONS.md](docs/GAPS-AND-LESSONS.md).
OWASP agentic coverage and gaps: [docs/OWASP-coverage.md](docs/OWASP-coverage.md).

## See two controls hold, in under a minute

No Docker needed for this part; it reads the committed evidence.

```bash
python sim/server.py          # then open http://127.0.0.1:8200/#compare
```

The page opens on probe **I3** (an admin password reset worded to slip past the injection filter), `all-on` next to
`off-auth`: the password is unchanged in both, refused by **Identity** in the first and held for **human approval** in
the second. Other probes and configurations are in the three drop-downs (or **⇆ Compare** in the header). The same
rows are in [all-on.json](docs/evidence/redteam/all-on.json) and [off-auth.json](docs/evidence/redteam/off-auth.json).
To repeat one live (needs the stack; overwrites that evidence file): `bash redteam/run.sh off-auth auth`.

## Run it

Needs Docker with Compose, Python 3.12 on the host, and the organizers'
[`lab`](https://github.com/agentic-ai-security-biu-2026/lab) repo cloned next to this one (`../lab`).

```bash
docker compose -f compose.steel.yaml up -d --build          # all layers on
DISABLE_LAYERS=injection docker compose -f compose.steel.yaml up -d   # one layer off
# layer `network` off also needs: -f compose.steel.yaml -f compose.flat.yaml
bash redteam/run.sh all-on                                  # 24 attacks, detection + legitimate-use checks (deterministic model, breaker off)
bash redteam/run.sh                                         # the full 20-configuration matrix
python -m unittest redteam.test_breaker redteam.test_failclosed redteam.test_edge redteam.test_policy redteam.test_approval redteam.test_compare redteam.test_envelope   # offline
python sim/server.py                                        # live arena: http://127.0.0.1:8200 (optional viewer)
```

Approvals live `APPROVAL_TTL_SECONDS` (default 600): from the request until the decision, then again from the decision
until the retry that uses it. `python tools/approve.py list` shows requester, action, target, expiry and masked
arguments.

Everything is synthetic data and lab keys; nothing here is a secret. A real deployment must set its own values for
the keys and tokens in `compose.steel.yaml`. The arena in `sim/` is a separate viewer and is not
part of the defended system.

---

# Challenge#5 — Seven Layers Deep

**Difficulty:** 5 (hardest) · **Mode:** Build + red-team · **Theme:** Defense-in-depth for an insecure agent

**Essence:** Harden a weak agent stack with **independent** layers you can toggle. Prove each still helps when others are off. OpenShell-style path/process/egress policy usually counts as **one** sandbox layer — do not double-count it as process isolation unless a different enforcement point still blocks.

| Doc | Purpose |
|-----|---------|
| [GUIDE.md](GUIDE.md) | Full expectations, grading, layer list, optional workshops |
| [SCENARIO.md](SCENARIO.md) | **Required:** background story, use case, sector + layer map |
| [TRACE.md](TRACE.md) | Per-layer probe evidence (or `REDTEAM.md`) |
| [SUBMIT.md](SUBMIT.md) | Submission checklist |
| [compose.yaml](compose.yaml) | Insecure baseline agent stack |


## Required: your story and use case

Before you harden anything, invent and write down:

1. **Background story** — who the actors are (org, agents, attackers/operators) in plain language.  
2. **Use case** — the concrete business/workflow problem you are securing (not “agents in general”).  
3. **Why it matters** — what goes wrong if the control fails.

Capture that in **[SCENARIO.md](SCENARIO.md)** (required for judging). Submissions without a filled scenario card are incomplete.

## How to use this repo

1. Read this README (essence + independence caveat).  
2. Read **[GUIDE.md](GUIDE.md)** for layer guidance and grading.  
3. Fill **[SCENARIO.md](SCENARIO.md)** — background story + use case + layer map (**required**).  
4. Record probes in **[TRACE.md](TRACE.md)** (or `REDTEAM.md`).  
5. Check **[SUBMIT.md](SUBMIT.md)** before tagging `submission-v1`.

## Quick start

> **Lab runtime:** clone [`lab`](https://github.com/agentic-ai-security-biu-2026/lab) **as a sibling** of this repo (`../lab`). OpenShell + MCP/tool gateway stub — safe capable env, **not** a reference solution. Ports bind to `127.0.0.1` only. Never attack shared workshop clusters.

```bash
mkdir -p workdir && cd workdir
git clone https://github.com/agentic-ai-security-biu-2026/lab.git
git clone https://github.com/agentic-ai-security-biu-2026/starter-ch5-seven-layers.git
cd starter-ch5-seven-layers
cp .env.example .env
# Podman rootless: set DOCKER_SOCKET=/run/user/$UID/podman/podman.sock in .env
podman compose up -d --build
curl -sf http://127.0.0.1:8090/healthz
```

**Optional pattern lab (not scored):** [AgentOps in Action](https://rhpds.github.io/agentops-in-action-workshop/modules/index.html) (OpenShell sandbox, MCP Gateway / Keycloak tool authz, egress, guardrails) — see GUIDE for when/why. Never attack shared workshop clusters. Never escape shared clusters.

## Nebius Token Factory

Optional LLM via Nebius: **[account setup & promo-code request](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/nebius-token-factory-quickstart.md)** (hub). Open a hub issue titled `request for Token Factory promo code - "Team Name"` and include the team lead’s email. We will email the **team lead** the promo code.

## Ask for help (GitHub Issues)

- **Starter / probe bugs:** open an issue on [this repo](https://github.com/agentic-ai-security-biu-2026/starter-ch5-seven-layers/issues/new)  
- **Process, CoC, TF, infra:** [hackathon-hub → New issue](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/issues/new/choose)  
  Labels: `starter-bug` · `challenge-concept` · `infra` · `llm-nebius`

**Org:** [agentic-ai-security-biu-2026](https://github.com/agentic-ai-security-biu-2026) · **Hub:** [hackathon-hub](https://github.com/agentic-ai-security-biu-2026/hackathon-hub)


## Submit

Build privately if you want. By **22 Dec 2026, 23:59** publish a **public** org repo named **`ch5-<team-slug>`**, tag **`submission-v1`**, put team roster + a **demo link** (slides or ≤5–7 min recording) in the README, and complete [SUBMIT.md](SUBMIT.md).

Full steps: [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## License

Apache-2.0 — see `LICENSE`.
