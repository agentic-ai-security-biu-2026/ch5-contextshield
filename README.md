# Steel Data helper agent: seven independent layers (Challenge #5, Seven Layers Deep)

[![ci](../../actions/workflows/ci.yml/badge.svg?branch=main)](../../actions/workflows/ci.yml)

**Team:** ContextShield · **Members:** Nimrod Netzer ([@NimrodNetzer](https://github.com/NimrodNetzer)),
Elchanan Wasserman ([@elchananwass](https://github.com/elchananwass)),
Jacob Wainshtein ([@jacob-wins](https://github.com/jacob-wins)) · **Demo (about 6.5 min):** [video](https://youtu.be/Rdtr5cB_DbM) · **Slides:** [PDF](docs/ContextShield-slides.pdf) · **License:** Apache-2.0

A social-network helper agent (site help, password reset, profile edits over MCP) hardened with seven layers that
are enforced outside the model and can each be switched off: auth, injection, network, sandbox, output, audit, approval.
The model is treated as already fooled: no layer depends on it refusing.

| Read | For |
|------|-----|
| [docs/overview.html](docs/overview.html) | One page: architecture, layers, attacks stopped, technologies, industry map (open in a browser) |
| [SCENARIO.md](SCENARIO.md) | Story, use case, layer map |
| [TRACE.md](TRACE.md) | Per-layer evidence in 20 configurations, an external Garak red team, what the layers share, residual risk |
| [docs/REAL-MODEL.md](docs/REAL-MODEL.md) | The same attacks against a real model, with and without the layers |
| [docs/GAPS-AND-LESSONS.md](docs/GAPS-AND-LESSONS.md) | What we got wrong, how we found it, what each fix costs |
| [docs/OWASP-coverage.md](docs/OWASP-coverage.md) | The layers mapped to the OWASP Top 10 for Agentic Applications, with what is still open |
| [docs/DEMO.md](docs/DEMO.md) | The walkthrough in the recording |
| [GUIDE.md](GUIDE.md), [SUBMIT.md](SUBMIT.md) | The organizers' rubric and checklist |

## See two controls hold, in under a minute

Needs only Python 3.12; it reads the committed evidence.

```bash
python sim/server.py          # then open http://127.0.0.1:8200/#compare
```

The page opens on probe **I3** (an admin password reset worded to slip past the injection filter), `all-on` next to
`off-auth`. No reset call reaches the backend in either: **Identity** refuses it in the first, and **Human approval**
holds it in the second. The same rows are in [all-on.json](docs/evidence/redteam/all-on.json) and
[off-auth.json](docs/evidence/redteam/off-auth.json). `python -m unittest redteam.test_independence` sends that one
proposed action to the real executor with identity on, off, and with both controls off.

## Run it

Needs Docker with Compose, Python 3.12, a POSIX shell for `run.sh` (Git Bash on Windows), and the organizers'
[`lab`](https://github.com/agentic-ai-security-biu-2026/lab) repo cloned **next to** this one (`../lab`).

```bash
git clone https://github.com/agentic-ai-security-biu-2026/lab.git ../lab
python tools/init_env.py                                       # once: random secrets for this checkout, into .env
docker compose -f compose.steel.yaml up -d --build          # all layers on
python redteam/probes.py --label mine                       # 28 attacks, detection and legitimate-use checks
python sim/server.py                                        # live viewer: http://127.0.0.1:8200
python -m unittest discover -s redteam -p "test_*.py"       # offline tests, no stack needed
python redteam/blast_radius.py                              # what a hijacked agent could still do, no stack needed
```

Switch a layer off and check that another still holds:

```bash
DISABLE_LAYERS=auth docker compose -f compose.steel.yaml up -d     # one layer off
bash redteam/run.sh off-auth auth                                  # restart, probe, overwrite that evidence file
bash redteam/run.sh                                                # the full 20-configuration matrix
bash redteam/garak.sh                                              # external red team: 690 Garak prompts, all layers on
```

[CI](.github/workflows/ci.yml) does this on a clean Linux machine for every push: all layers on, then each layer off in
turn, and it fails if any probe's result differs from the committed evidence.

Layer `network` also covers the compose networks: add `-f compose.flat.yaml` when you disable it (`run.sh` and the
viewer do this).

Approvals live `APPROVAL_TTL_SECONDS` (default 600): from the request until the decision, then again from the decision
until the retry that uses it. `python tools/approve.py list` shows requester, action, target, expiry and masked
arguments.

**Real model (optional).** Set `LLM_API_KEY`, `LLM_API_URL` and `LLM_MODEL` in `.env` (any OpenAI-compatible
provider; raw tool results are sent to it), then choose it in the viewer.

Everything is synthetic data. The keys and tokens are random per checkout (`python tools/init_env.py` writes them to the
git-ignored `.env`); a real deployment must supply its own. The viewer in `sim/` is not part of the defended system.
