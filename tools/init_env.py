"""Gives this checkout its own random secrets, in .env (git-ignored). Run once; compose refuses to start without them.
Lines already in .env are kept, so it is safe to run again."""
import os
import secrets

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, ".env")
SERVICES = ("INPUT_GUARD", "ORCHESTRATOR", "EXEC_GENERAL", "EXEC_USERDATA", "SANDBOX_RUNNER", "OUTPUT_GUARD",
            "APPROVAL", "STEEL_BACKEND", "EGRESS_PROXY")
ENVELOPE = ("ORCHESTRATOR", "EXEC_GENERAL", "EXEC_USERDATA", "SANDBOX_RUNNER", "OUTPUT_GUARD")
NAMES = ["SESSION_KEY", "APPROVER_TOKEN", "APPROVAL_SERVICE_TOKEN", "EXEC_SERVICE_TOKEN", "BACKEND_TOKEN",
         "BACKEND_AUTH_TOKEN", "GATEWAY_TOKEN_GENERAL", "GATEWAY_TOKEN_USERDATA"]
NAMES += ["ENVELOPE_KEY_" + n for n in ENVELOPE] + ["AUDIT_TOKEN_" + n for n in SERVICES]

if __name__ == "__main__":
    text = open(PATH, encoding="utf-8-sig").read() if os.path.isfile(PATH) else ""
    have = {line.partition("=")[0].strip() for line in text.splitlines() if line.partition("=")[2].strip()}
    new = [f"{n}={secrets.token_hex(16)}\n" for n in NAMES if n not in have]
    if new:
        with open(PATH, "a", encoding="utf-8", newline="\n") as f:
            f.write(("" if not text or text.endswith("\n") else "\n") + "".join(new))
    print(f"{PATH}: {len(new)} secrets added, {len(NAMES) - len(new)} already there")
