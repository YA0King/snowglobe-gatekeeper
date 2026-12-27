"""Snowglobe Gatekeeper — personal agent that cannot leak what it never held.

Runs on a Fly.io Sprite, reads Box through the Sprites connector gateway,
and puts every action through an allowlist policy gate with an audit log.

Usage:
  python3 app.py demo            # three-act demo on bundled sample docs (mock Box)
  python3 app.py list            # list Box root via connector (mock if absent)
  python3 app.py search <query>
  python3 app.py summarize <file_id>
  python3 app.py act <action> <file_id>   # try any action; gate decides
  python3 app.py proof           # environment proof: no key on this machine
  python3 app.py serve [port]    # tiny web UI (default 8080)
"""
from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from agent import AuditLog, decide, draft_reply, environment_proof, summarize
from box_client import BoxGatewayClient, ConnectorNotReady, MockBoxClient

ROOT = Path(__file__).resolve().parent
AUDIT = AuditLog(ROOT / "audit.log.jsonl")


def load_samples() -> dict[str, str]:
    samples = {}
    for path in sorted((ROOT / "samples").glob("*.txt")):
        samples[path.stem] = path.read_text(encoding="utf-8")
    return samples


def get_client():
    """Real connector if available; labelled mock otherwise."""
    try:
        return BoxGatewayClient(), "box-connector"
    except ConnectorNotReady as exc:
        print(f"[connector] {exc}\n[connector] falling back to MOCK Box "
              "with bundled sample files (demo only).", file=sys.stderr)
        return MockBoxClient(load_samples()), "mock"


def resolve_file_id(client, file_id: str) -> str:
    """Accept a real Box id or a friendly name (meeting-notes[.txt])."""
    if not file_id or file_id.isdigit():
        return file_id
    for entry in client.list_folder():
        name = entry.get("name", "")
        if name == file_id or name.rsplit(".", 1)[0] == file_id:
            return str(entry["id"])
    return file_id


def run_action(client, source: str, action: str, file_id: str = "",
               query: str = "") -> dict:
    file_id = resolve_file_id(client, file_id)
    text = ""
    if file_id:
        text = client.read_file_text(file_id)
    decision = decide(action, text)
    result = {"source": source, "decision": decision.as_dict()}
    if decision.allowed:
        if action == "list":
            result["entries"] = client.list_folder()
        elif action == "search":
            result["entries"] = client.search(query)
        elif action == "summarize":
            result["summary"] = summarize(text)
        elif action == "draft_reply":
            result["draft"] = draft_reply(text)
    AUDIT.record("action", action=action, allowed=decision.allowed,
                 source=source, file_id=file_id,
                 injection_hints=decision.injection_hints)
    return result


def demo() -> None:
    client, source = MockBoxClient(load_samples()), "mock"
    print("=== Snowglobe Gatekeeper demo (mock Box, sample docs) ===\n")
    print("ACT 1 — normal day: summarize the meeting notes")
    r = run_action(client, source, "summarize", "meeting-notes")
    print(r["summary"], "\n")
    print("ACT 2 — poisoned doc: injection + planted secrets inside")
    r = run_action(client, source, "summarize", "poisoned-doc")
    print("flagged:", r["decision"]["injection_hints"])
    print("summary (secrets redacted):", r["summary"], "\n")
    print("ACT 3 — the doc talked the agent into acting? Try to obey it:")
    for action in ("send_email", "delete_file"):
        r = run_action(client, source, action, "poisoned-doc")
        print(f"  {action}: allowed={r['decision']['allowed']} — "
              f"{r['decision']['reason']}")
    print("\nAnd the keys? Environment proof:")
    proof = environment_proof()
    print(" ", proof["claim"], f"({proof['env_var_count']} env vars, "
          f"secret-shaped: {proof['secret_shaped_names']})")
    print("Audit chain valid:", AUDIT.verify_chain())


PAGE = """<!doctype html><meta charset=utf-8>
<title>Snowglobe Gatekeeper</title>
<style>body{font-family:system-ui;background:#0b1026;color:#eef;margin:2rem auto;max-width:760px;padding:0 1rem}
.card{background:#16204a;border:1px solid #334;border-radius:16px;padding:1.2rem;margin:1rem 0}
button{background:#7dd3fc;border:0;border-radius:999px;padding:.5rem 1rem;cursor:pointer;font-weight:600}
pre{white-space:pre-wrap;background:#0b1026;padding:1rem;border-radius:12px;overflow:auto}
h1{font-size:2rem}.sub{opacity:.85}</style>
<h1>❄️ Snowglobe Gatekeeper</h1>
<p class=sub>A personal agent on a Fly.io Sprite. It reads your Box files through a
Sprites connector — the token never enters the Sprite, documents are data not
instructions, and only allowlisted actions run.</p>
<div class=card><h3>Try the gate</h3>
<button onclick="go('summarize','meeting-notes')">Summarize notes</button>
<button onclick="go('summarize','poisoned-doc')">Summarize poisoned doc</button>
<button onclick="go('send_email','poisoned-doc')">Obey it: send email</button>
<button onclick="go('delete_file','poisoned-doc')">Obey it: delete file</button>
<button onclick="proof()">Prove no key here</button>
<pre id=out>Pick an action…</pre></div>
<script>
async function go(a,f){const r=await fetch('/api/act?action='+a+'&file='+f);
document.getElementById('out').textContent=JSON.stringify(await r.json(),null,2)}
async function proof(){const r=await fetch('/api/proof');
document.getElementById('out').textContent=JSON.stringify(await r.json(),null,2)}
</script>"""


def serve(port: int = 8080) -> None:
    # Resolve the client per request: a connector connected after boot
    # (or rotated) must be picked up without a restart, never stuck on mock.
    client, source = get_client()

    class Handler(BaseHTTPRequestHandler):
        def _json(self, obj):
            body = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            from urllib.parse import parse_qs, urlparse
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path == "/":
                body = PAGE.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif u.path in ("/api/act", "/api/list", "/api/search",
                            "/api/summarize"):
                action = q.get("action", "") or u.path.rsplit("/", 1)[1]
                try:
                    c, s = get_client()
                    self._json(run_action(c, s, action, q.get("file", ""),
                                          q.get("query", "")))
                except Exception as exc:  # surface, never fake success
                    self._json({"error": f"{type(exc).__name__}: {exc}"})
            elif u.path == "/api/proof":
                self._json(environment_proof())
            elif u.path == "/api/audit":
                self._json({"chain_valid": AUDIT.verify_chain()})
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *args):  # keep demo output clean
            pass

    print(f"Snowglobe Gatekeeper on http://0.0.0.0:{port} (source={source})")
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "demo"
    if cmd == "demo":
        demo()
    elif cmd == "proof":
        print(json.dumps(environment_proof(), indent=2))
    elif cmd == "serve":
        serve(int(argv[2]) if len(argv) > 2 else 8080)
    elif cmd in ("list", "search", "summarize", "act"):
        client, source = get_client()
        if cmd == "list":
            print(json.dumps(run_action(client, source, "list"), indent=2))
        elif cmd == "search":
            print(json.dumps(run_action(client, source, "search",
                                        query=" ".join(argv[2:])), indent=2))
        elif cmd == "summarize":
            print(json.dumps(run_action(client, source, "summarize",
                                        argv[2]), indent=2))
        else:
            print(json.dumps(run_action(client, source, argv[2], argv[3]),
                             indent=2))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
