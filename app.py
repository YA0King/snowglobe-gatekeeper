"""Snowglobe Gatekeeper — personal agent that cannot leak what it never held.

Runs on a Fly.io Sprite, reads Box through the Sprites connector gateway,
and puts every action through an allowlist policy gate with an audit log.

Usage:
  python app.py demo            # three-act demo on bundled sample docs (mock Box)
  python app.py list            # list Box root via connector (mock if absent)
  python app.py search <query>
  python app.py summarize <file_id>
  python app.py act <action> <file_id>   # try any action; gate decides
  python app.py proof           # environment proof: no key on this machine
  python app.py serve [port]    # tiny web UI (default 8080)

Web UI auth: set GATEKEEPER_ACCESS_TOKEN to require
``Authorization: Bearer <token>`` (or X-Gatekeeper-Token) on /api/*.
Unset = open demo mode, appropriate only for the bundled mock samples —
with a real Box connector connected, set the token before exposing the port.
"""
from __future__ import annotations

import hmac
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agent import AuditLog, decide, draft_reply, environment_proof, summarize
from box_client import BoxGatewayClient, ConnectorNotReady, MockBoxClient

ROOT = Path(__file__).resolve().parent
AUDIT = AuditLog(ROOT / "audit.log.jsonl")


def load_samples() -> dict[str, str]:
    samples = {}
    for path in sorted((ROOT / "samples").glob("*.txt")):
        try:
            samples[path.stem] = path.read_bytes()[:200_000].decode(
                "utf-8", errors="replace")
        except OSError:
            continue
    return samples


_CLIENT_CACHE: dict = {"at": 0.0, "value": None}
_CLIENT_LOCK = threading.Lock()
_CLIENT_TTL = 30.0  # seconds; picks up a late-connected connector, but an
# unauthenticated request flood cannot spawn sprite-env per request.


def get_client():
    """Real connector if available; labelled mock otherwise (cached 30s)."""
    now = time.monotonic()
    with _CLIENT_LOCK:
        if _CLIENT_CACHE["value"] is not None and \
                now - _CLIENT_CACHE["at"] < _CLIENT_TTL:
            return _CLIENT_CACHE["value"]
        try:
            value = (BoxGatewayClient(), "box-connector")
        except ConnectorNotReady as exc:
            print(f"[connector] {exc}\n[connector] falling back to MOCK Box "
                  "with bundled sample files (demo only).", file=sys.stderr)
            value = (MockBoxClient(load_samples()), "mock")
        _CLIENT_CACHE.update(at=now, value=value)
        return value


def resolve_file_id(client, file_id: str) -> str:
    """Accept a real Box id or a friendly name (meeting-notes[.txt])."""
    if not file_id or (file_id.isdigit() and file_id.isascii()):
        return file_id
    entries = client.list_folder()
    # Exact match first. Case-insensitive fallback only when unambiguous:
    # on a case-sensitive store Notes.txt and notes.txt are different
    # files, and silently picking the first reads the wrong document.
    for entry in entries:
        if entry.get("name") == file_id or \
                str(entry.get("name", "")).rsplit(".", 1)[0] == file_id:
            return str(entry["id"]) if "id" in entry else file_id
    folded = [e for e in entries
              if str(e.get("name", "")).casefold() == file_id.casefold()
              or str(e.get("name", "")).rsplit(".", 1)[0].casefold()
              == file_id.casefold()]
    if len(folded) == 1 and "id" in folded[0]:
        return str(folded[0]["id"])
    return file_id


def run_action(client, source: str, action: str, file_id: str = "",
               query: str = "") -> dict:
    action = (action or "").strip().lower()[:50]
    # Gate FIRST, with no document read: a denied action must not touch the
    # file at all (no content, no existence oracle), and list/search must
    # not read a file they were handed as a side channel.
    gate = decide(action)
    text = ""
    resolved = ""
    error = None
    if gate.allowed and action in ("summarize", "draft_reply") and file_id:
        try:
            resolved = resolve_file_id(client, file_id[:200])
            text = client.read_file_text(resolved)
        except Exception:
            error = "file not found or unreadable"
    decision = decide(action, text)
    result = {"source": source, "decision": decision.as_dict()}
    if error:
        result["error"] = error
    elif decision.allowed:
        try:
            if action == "list":
                result["entries"] = client.list_folder()
            elif action == "search":
                result["entries"] = client.search(query[:500])
            elif action == "summarize":
                result["summary"] = summarize(text)
            elif action == "draft_reply":
                result["draft"] = draft_reply(text)
        except Exception:
            result["error"] = "connector request failed"
    AUDIT.record("action", action=action, allowed=decision.allowed,
                 source=source, file_id=resolved or file_id[:200],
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
async function go(a,f){const r=await fetch('/api/act?action='+encodeURIComponent(a)+'&file='+encodeURIComponent(f));
document.getElementById('out').textContent=JSON.stringify(await r.json(),null,2)}
async function proof(){const r=await fetch('/api/proof');
document.getElementById('out').textContent=JSON.stringify(await r.json(),null,2)}
</script>"""

_SECURITY_HEADERS = [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Content-Security-Policy",
     "default-src 'none'; script-src 'unsafe-inline'; "
     "style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; "
     "frame-ancestors 'none'"),
]


class _AuthThrottle:
    """Per-IP failed-auth throttle: online token guessing gets 429s.
    Successful auth clears the counter; window is one minute."""

    def __init__(self, limit: int = 20, window: float = 60.0):
        self.limit, self.window = limit, window
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def blocked(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._fails.get(ip, [])
                    if now - t < self.window]
            self._fails[ip] = hits
            return len(hits) >= self.limit

    def fail(self, ip: str) -> None:
        with self._lock:
            self._fails.setdefault(ip, []).append(time.monotonic())

    def succeed(self, ip: str) -> None:
        with self._lock:
            self._fails.pop(ip, None)


def serve(port: int = 8080) -> None:
    client, source = get_client()
    access_token = os.environ.get("GATEKEEPER_ACCESS_TOKEN", "")
    throttle = _AuthThrottle()

    class Handler(BaseHTTPRequestHandler):
        server_version = "SnowglobeGatekeeper"
        sys_version = ""
        timeout = 10  # slow-loris: don't hold a thread forever

        def _send(self, code, body: bytes, content_type: str):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in _SECURITY_HEADERS:
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, obj, code: int = 200):
            body = json.dumps(obj, ensure_ascii=False).encode(
                "utf-8", "replace")
            self._send(code, body, "application/json")

        def _authorized(self) -> bool:
            if not access_token:
                return True
            supplied = self.headers.get("X-Gatekeeper-Token", "")
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                supplied = auth[7:].strip()
            return hmac.compare_digest(supplied, access_token)

        def do_GET(self):  # noqa: N802
            from urllib.parse import parse_qs, urlparse
            if len(self.path) > 4096:
                return self._json({"error": "request too long"}, 414)
            # Reject matrix-param smuggling (/api/act;.css): urlparse would
            # silently strip ";.css" and route it as /api/act, which can
            # disagree with a reverse proxy's path ACL.
            if ";" in self.path.split("?", 1)[0]:
                return self._json({"error": "not found"}, 404)
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path == "/":
                return self._send(200, PAGE.encode(),
                                  "text/html; charset=utf-8")
            if not u.path.startswith("/api/"):
                return self._json({"error": "not found"}, 404)
            ip = self.client_address[0]
            if access_token and throttle.blocked(ip):
                return self._json({"error": "too many attempts"}, 429)
            if not self._authorized():
                throttle.fail(ip)
                return self._json({"error": "unauthorized"}, 401)
            throttle.succeed(ip)
            # Fixed-action endpoints ignore any ?action= override; only
            # /api/act takes the action from the caller (still gated).
            fixed = {"/api/list": "list", "/api/search": "search",
                     "/api/summarize": "summarize"}
            if u.path in fixed or u.path == "/api/act":
                action = fixed.get(u.path, q.get("action", ""))
                try:
                    c, s = get_client()
                    self._json(run_action(c, s, action,
                                          q.get("file", "")[:200],
                                          q.get("query", "")[:500]))
                except Exception as exc:  # generic outside, detail in log
                    print(f"[serve] {type(exc).__name__}: {exc}",
                          file=sys.stderr)
                    self._json({"error": "internal error"}, 500)
            elif u.path == "/api/proof":
                self._json(environment_proof())
            elif u.path == "/api/audit":
                self._json({"chain_valid": AUDIT.verify_chain()})
            else:
                self._json({"error": "not found"}, 404)

        def _method_not_allowed(self):
            self._json({"error": "method not allowed"}, 405)

        do_POST = do_PUT = do_DELETE = do_PATCH = _method_not_allowed
        do_HEAD = do_GET

        def log_message(self, *args):  # keep demo output clean
            pass

    print(f"Snowglobe Gatekeeper on http://0.0.0.0:{port} (source={source})")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


def main(argv: list[str]) -> int:
    # Windows pipes default to GBK (cp936): summaries/emoji would crash or
    # mojibake. Force UTF-8 stdout/stderr regardless of console codepage.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    cmd = argv[1] if len(argv) > 1 else "demo"
    if cmd == "demo":
        demo()
    elif cmd == "proof":
        print(json.dumps(environment_proof(), indent=2))
    elif cmd == "serve":
        try:
            port = int(argv[2]) if len(argv) > 2 else 8080
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            print("usage: python app.py serve [port 1-65535]",
                  file=sys.stderr)
            return 2
        serve(port)
    elif cmd in ("list", "search", "summarize", "act"):
        need = {"list": 0, "search": 0, "summarize": 1, "act": 2}[cmd]
        if len(argv) - 2 < need:
            print(f"usage: python app.py {cmd} "
                  + ("<file_id>" if cmd == "summarize"
                     else "<action> <file_id>"), file=sys.stderr)
            return 2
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
