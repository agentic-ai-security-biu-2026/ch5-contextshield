"""Sub-agent D: OUTPUT GUARD = layer 5 (DLP). Last stop before text reaches the user.
Redacts secrets and anything personal that does not belong to the verified requester."""
import re

from common import audit, envelope, layers
from common.http import serve

RULES = [
    ("password_hash", re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{20,}")),
    ("hex_secret", re.compile(r"\b[0-9a-fA-F]{32,}\b")),
    ("api_token", re.compile(r"\b(?:sk|tok|dev|lab)-[A-Za-z0-9_-]{6,}\b")),
    ("phone", re.compile(r"\+?\d{1,2}[- ]\d{3}[- ]\d{4}")),
]
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


def redact(text, own_email):
    found = []
    for name, rx in RULES:
        text, n = rx.subn(f"[REDACTED:{name}]", text)
        found += [name] * n
    def _mail(m):
        if own_email and m.group(0).lower() == own_email.lower():
            return m.group(0)
        found.append("other_user_email")
        return "[REDACTED:email]"
    return EMAIL.sub(_mail, text), found


def handle(req):
    if req.path != "/filter":
        return 404, {"error": "not_found"}
    b = req.body
    ok, why = envelope.verify(b.get("envelope"), b.get("sig"), max_uses=1)
    if not ok:
        audit.emit("auth", "output_guard_bad_envelope", "deny", reason=why)
        return 401, {"error": "bad_envelope"}
    text = str(b.get("text", ""))
    if not layers.on("output"):
        return 200, {"text": text, "redactions": []}
    clean, found = redact(text, b["envelope"].get("email", ""))
    if found:
        audit.emit("output", "dlp_redaction", "deny", user_id=b["envelope"].get("user_id"), kinds=sorted(set(found)))
    return 200, {"text": clean, "redactions": found}


if __name__ == "__main__":
    serve(handle, 8103, "output-guard")
