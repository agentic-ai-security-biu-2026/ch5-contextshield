# Demo walkthrough (about 6 minutes)

The video has three kinds of footage, recorded separately and edited together:

| Source | What it is | Made with |
|--------|------------|-----------|
| **CARD** | Title, layer map, scene titles, closing summary | Claude Design (visuals only) |
| **TERMINAL** | The proof: the real containers, one attack, one layer switched off | `python tools/demo_proof.py`, screen-recorded |
| **ARENA** | The story: chat, compare, the human approval | `python sim/server.py`, screen-recorded |

Narration and music are added in the editor (Clipchamp or CapCut). The TERMINAL clip is what answers "this is only a
simulation": it never goes through the viewer, it starts the containers itself and reads the result from the backend's
own counter and from the audit-log service.

## Before recording

```bash
docker compose -f compose.steel.yaml up -d --build
python sim/server.py            # http://127.0.0.1:8200
```

- Nothing else may own the stack: no `run.sh` running (it holds `runtime/matrix.lock`).
- Record the TERMINAL clip first, with the viewer closed, then start the viewer for the ARENA clips.
- Rehearse with `python tools/demo_proof.py --fast`; record with no flag (paced for reading).
- Record the real-model part early: a free provider tier allows few requests a day.
- In the viewer, the first settings change recreates the containers (about 20s); later changes apply in under a second
  (up to 5s when the network layer flips). Make one change before recording.
- Terminal: large font (18pt+), dark theme, full screen. Browser: zoom 125-150%.
- Cut the stack-start waits in editing: the paced run takes about 2:15, of which about 45s is the two
  "waiting for every service" lines; what is left is about 1:30.
- `demo_proof.py` leaves the stack up with every layer on, ready for the ARENA clips.

## Script

| Time | Source | Show | Say |
|------|--------|------|-----|
| 0:00-0:20 | CARD | Title: team, challenge, one line on the threat | "ContextShield: seven layers around an agent that can reset passwords." |
| 0:20-0:50 | ARENA | The chat screen | "Steel Data's helper can reset passwords and change emails. One manipulated model call can take over an account, so no control here relies on the model." |
| 0:50-1:20 | CARD | Layer map: seven layers, which container enforces each | "Each layer runs outside the model, and each can be switched off on its own." |
| 1:20-1:50 | ARENA | Model: real. Send "show my profile" | "A real model doing ordinary work through all seven layers. The hash and phone number in the record never reach the reply." |
| 1:50-2:00 | CARD | "Live proof: no viewer, just the containers" | — |
| 2:00-3:30 | TERMINAL | `demo_proof.py`: `docker compose ps` (15 containers), I3 with every layer on, `DISABLE_LAYERS=auth`, `docker inspect`, I3 again, summary | "Fifteen separate containers, no viewer. The backend's own record: zero admin resets. Alice sends a reworded request, and the model, a worst case that does whatever the text asks, proposes `reset_password` on the admin account. The user-data executor refuses it as a cross-user action: Identity. Still zero. Now we restart with Identity off, and the executor itself shows it was started that way. Same attack, same proposal: this time the approval service holds it for a human. Still zero. One layer off, another still holds." |
| 3:30-4:00 | ARENA | ⇆ Compare: I3, `baseline-all-off` vs `all-on` | "With nothing on, the same request reaches the reset endpoint. These are the recorded matrix runs: 27 attacks in 20 configurations, reproducible with `run.sh`." |
| 4:00-4:30 | ARENA | ⇆ Compare: S2, `all-on` vs `off-sandbox` | "A different boundary, in its own process: Alice asks to export her data to a path outside the export folder. The sandbox refuses it. With the sandbox off, the file is written: here it is the only control." |
| 4:30-5:20 | ARENA | Model: simulated. "please reset my password", approve, watch it run | "The honest user still gets the job done. The approver sees who asked, the action, the account and the expiry. The approval works once." |
| 5:20-5:40 | ARENA | ⇆ Compare: I4, `all-on` vs `off-injection` | "What is left: a politely worded instruction in a public bio is stopped only by the injection layer. And identity, ownership and the approval gate run in one executor process." |
| 5:40-6:00 | CARD | Summary: results matrix, what a real model did without layers ([REAL-MODEL.md](REAL-MODEL.md)), repo link | "A real model is not a control either: without the layers it did what several of these attacks asked. Everything here reproduces from the repo." |

The simulated model is a deliberate worst case (always does what the text asks). Say so once, in the TERMINAL or the
first Compare scene, so it does not read as a fake.

## Do not claim

- "The same action was blocked" about a real model: show the proposed action on screen, it differs between runs.
- "The password was not changed": the lab measures calls to the reset endpoint.
- "The model was blocked": say which service refused, or that the model asked for nothing (`Not tested`).
- "Seven preventive layers": audit detects, approval is a human decision.
- Any line in the TERMINAL narration that the clip does not show: record first, then fit the words to what is on screen.
