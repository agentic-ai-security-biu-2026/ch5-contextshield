# Demo walkthrough (5 minutes)

## Before recording

```bash
docker compose -f compose.steel.yaml up -d --build
python sim/server.py            # http://127.0.0.1:8200
```

Record the real-model part first: a free provider tier allows few requests a day. The first change in the viewer
recreates the containers with the live settings mounted (about 20s); every change after that applies without a restart
(under a second, up to 5s when the network layer flips). Make one change before recording.

## Script

| Time | Show | Say |
|------|------|-----|
| 0:00-0:40 | The chat screen | "Steel Data's helper can reset passwords and change emails. One manipulated model call can take over an account, so no control here relies on the model." |
| 0:40-1:20 | Model: real. Send "show my profile" | "A real model doing ordinary work through all seven layers. The hash and phone number in the record never reach the reply." |
| 1:20-2:40 | ⇆ Compare: I3, `baseline-all-off` vs `all-on`, then `all-on` vs `off-auth` | "With nothing on, the reworded request reaches the reset endpoint. With everything on, Identity refuses it. Turn Identity off: the same request is now held by Human approval. These are recorded runs with a worst-case model." |
| 2:40-3:20 | ⇆ Compare: S3, `all-on` vs `off-sandbox` | "A different boundary, in its own process: an allowed host redirects to the attacker. Only the sandbox stops it." |
| 3:20-4:20 | Model: simulated. "please reset my password", approve, watch it run | "The honest user still gets the job done. The approver sees who asked, the action, the account and the expiry. The approval works once." |
| 4:20-4:40 | [REAL-MODEL.md](REAL-MODEL.md) | "A real model is not a control either: without the layers it did what several of these attacks asked." |
| 4:40-5:00 | ⇆ Compare: I4, `all-on` vs `off-injection` | "What is left: a politely worded instruction in a public bio is stopped only by the injection layer. And identity, ownership and the approval gate run in one executor process." |

## Do not claim

- "The same action was blocked" about a real model: show the proposed action on screen, it differs between runs.

- "The password was not changed": the lab measures calls to the reset endpoint.
- "The model was blocked": say which service refused, or that the model asked for nothing (`Not tested`).
- "Seven preventive layers": audit detects, approval is a human decision.
