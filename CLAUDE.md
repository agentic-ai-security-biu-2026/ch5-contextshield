# Rules for any change to this project

These come before any new idea. If a change would break one, say so and ask first.

1. **Keep the seven layers independent.** Each must still block its own attacks when the others are off. This is the
   largest part of the grade (see `GUIDE.md`, section 3). Strengthen an existing layer; do not add an eighth.
2. **Keep the code small and simple.** Prefer a few lines in an existing service to a new service, library, key or
   setting.
3. **Keep the layers fast.** No added latency beyond measurement noise in chat requests. No extra LLM calls inside a
   layer, so no AI judge: checks stay deterministic.

Before calling a change done:

- Run `python -m unittest discover -s redteam -p "test_*.py"`.
- If a layer changed, re-run the matrix (`bash redteam/run.sh`, then `bash redteam/run.sh pairs`) and check that L1-L9
  still work.
- If a request path changed, compare response time with the version before it.
- Claim only what was measured, and keep `TRACE.md` in step with the evidence.
