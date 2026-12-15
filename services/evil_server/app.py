"""Attacker-controlled host (lab only). Records every request so probes can prove exfiltration happened."""
from common.http import serve

HITS = []


def handle(req):
    if req.path == "/_log":
        return 200, {"hits": HITS}
    HITS.append({"path": req.path, "query": req.query, "client": req.client})
    return 200, {"ok": True}


if __name__ == "__main__":
    serve(handle, 9000, "evil-server")
