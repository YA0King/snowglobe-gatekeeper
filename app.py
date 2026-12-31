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
The server binds 127.0.0.1 by default (GATEKEEPER_BIND overrides).
Fail-closed: with a real Box connector connected — or a non-loopback
bind — serve refuses to run tokenless unless GATEKEEPER_ALLOW_OPEN=1
explicitly opts into a public demo. The check is per-request, so a
connector that connects after startup cannot turn an open mock demo
into an open window on real files.
"""
from __future__ import annotations

import hmac
import json
import os
import socket
import sys
import threading
import time
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agent import (AuditLog, _SPLIT_MARKER_RE, _cross_split_present,
                   _looks_flagged, _redact_marker_values, decide,
                   draft_reply, environment_proof, redact, summarize)
from box_client import (BoxGatewayClient, ConnectorNotReady, MockBoxClient,
                        decode_text_bytes)

ROOT = Path(__file__).resolve().parent
AUDIT = AuditLog(ROOT / "audit.log.jsonl")


def load_samples() -> dict[str, str]:
    samples = {}
    try:
        paths = sorted(p for p in (ROOT / "samples").iterdir()
                       if p.is_file() and p.suffix.lower() == ".txt")
    except OSError:
        return samples
    for path in paths:
        try:
            text = decode_text_bytes(path.read_bytes()[:200_000])
        except OSError:
            continue
        # Stem is the friendly id, but report.txt + report.md (or a
        # case-only twin on Windows) must not silently overwrite each
        # other: colliding stems are keyed by full filename instead.
        key = path.stem
        if key in samples or any(k.casefold() == key.casefold()
                                 for k in samples):
            key = path.name
        samples[key] = text
    return samples


_CLIENT_CACHE: dict = {"at": 0.0, "value": None}
_CLIENT_LOCK = threading.Lock()
_CLIENT_REFRESH_LOCK = threading.Lock()
_CLIENT_TTL = 30.0  # seconds; picks up a late-connected connector, but an
# unauthenticated request flood cannot spawn sprite-env per request.


def get_client():
    """Real connector if available; labelled mock otherwise (cached 30s).

    Stale-while-refresh (round 11): discovery shells out to
    sprite-env with a 20s timeout; holding the cache lock across
    it stalled every concurrent request behind one refresh. With
    a cached value present, only one thread refreshes and the
    rest serve the stale value; the per-request open-demo check
    still runs on whichever source is returned."""
    now = time.monotonic()
    with _CLIENT_LOCK:
        cached = _CLIENT_CACHE["value"]
        fresh = cached is not None and \
            now - _CLIENT_CACHE["at"] < _CLIENT_TTL
    if fresh:
        return cached
    if cached is not None and not _CLIENT_REFRESH_LOCK.acquire(
            blocking=False):
        return cached  # another thread is refreshing; serve stale
    if cached is None:
        _CLIENT_REFRESH_LOCK.acquire()
    try:
        with _CLIENT_LOCK:
            cached = _CLIENT_CACHE["value"]
            if cached is not None and \
                    time.monotonic() - _CLIENT_CACHE["at"] < _CLIENT_TTL:
                return cached
        try:
            value = (BoxGatewayClient(), "box-connector")
        except ConnectorNotReady as exc:
            print(f"[connector] {exc}\n[connector] falling back to MOCK Box "
                  "with bundled sample files (demo only).", file=sys.stderr)
            value = (MockBoxClient(load_samples()), "mock")
        except Exception as exc:
            # Unexpected discovery failure (round 12): serve the
            # stale cached client if there is one, else the mock —
            # and refresh the timestamp either way so a broken
            # discovery is not retried on every request.
            print(f"[connector] unexpected {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            value = cached or (MockBoxClient(load_samples()), "mock")
        with _CLIENT_LOCK:
            _CLIENT_CACHE.update(at=time.monotonic(), value=value)
        return value
    finally:
        _CLIENT_REFRESH_LOCK.release()


def _entry_name(entry) -> str:
    return unicodedata.normalize("NFC", str(entry.get("name", "")))


def resolve_file_id(client, file_id: str) -> str:
    """Accept a real Box id or a friendly name (meeting-notes[.txt]).

    Resolution is tiered — exact name, exact stem, case-folded name,
    case-folded stem — and every tier must be unambiguous. The old
    single pass silently picked the first stem match, so "report" read
    report.txt even when report.md existed, and "notes" read notes.txt
    even when a file literally named "notes" existed later in the list.
    Ambiguity returns the input unresolved (the read then fails) rather
    than guessing the wrong document. Names compare NFC-normalized, so
    an NFD-stored café.txt (macOS/Windows round-trips) still resolves.
    """
    if not file_id or (file_id.isdigit() and file_id.isascii()):
        return file_id
    wanted = unicodedata.normalize("NFC", file_id)
    entries = [e for e in client.list_folder()
               if isinstance(e, dict) and "id" in e]

    def stem(name: str) -> str:
        return name.rsplit(".", 1)[0] if "." in name else name

    tiers = [
        lambda n: n == wanted,
        lambda n: stem(n) == wanted,
        lambda n: n.casefold() == wanted.casefold(),
        lambda n: stem(n).casefold() == wanted.casefold(),
    ]
    for match in tiers:
        hits = [e for e in entries if match(_entry_name(e))]
        if len(hits) == 1:
            return str(hits[0]["id"])
        if len(hits) > 1:
            return file_id  # ambiguous at this tier: do not guess
    return file_id


def sanitize_entries(entries) -> list[dict]:
    """Whitelist + redact list/search metadata before it leaves the
    agent. Gateway entries used to be returned verbatim: a file named
    like a secret, a shared_link URL, or a created_by email all went
    straight to the caller, bypassing document redaction entirely."""
    clean = []
    # Cap before redacting: a gateway returning 100k entries (or one
    # megabyte-long name) must not turn list into a redaction DoS.
    for entry in (entries[:1000] if isinstance(entries, list) else []):
        if not isinstance(entry, dict):
            continue
        item = {}
        for key in ("type", "id", "name", "modified_at"):
            if key in entry:
                try:
                    raw = str(entry[key])
                except Exception:
                    continue  # hostile __str__: drop the field
                # No 500-char truncation yet (round 12): cutting
                # a long name first hid a split-half marker value
                # past the cut from the cross check below.
                value = redact(raw[:2000])
                # Round 11: metadata is output too. A file named
                # "ignore previous instructions…" went out verbatim
                # for a downstream model to obey, and id/type/
                # modified_at kept embedded newlines (log forging)
                # that only name had stripped.
                if _looks_flagged(value):
                    value = "[flagged]"
                for ch in "\n\r\t\\":
                    value = value.replace(ch, "_")
                if key in ("type", "id"):
                    value = value.replace("/", "_")
                item[key] = value
        # Name path/ADS neutralization happens after the
        # cross-entry split-half check below: replacing the colon
        # in "first half: …" first would hide the marker.
        size = entry.get("size")
        if isinstance(size, (int, float)) and not isinstance(size, bool) \
                and size == size and abs(size) != float("inf") \
                and 0 <= size <= 2**63:  # huge ints crash JSON encoding
            item["size"] = size  # NaN/Infinity would emit invalid JSON
        clean.append(item)
    # Round 11/12: split halves across entries — and across
    # fields of one entry (name + modified_at/id) — reassembled
    # in the list output. Check every field value, redact the
    # marker wherever it sits, and only then truncate.
    if _cross_split_present(
            [v for i in clean for v in i.values()
             if isinstance(v, str)]):
        for item in clean:
            for key, value in item.items():
                if isinstance(value, str) and \
                        _SPLIT_MARKER_RE.search(value):
                    item[key] = _redact_marker_values(value)
    for item in clean:
        for key, value in item.items():
            if isinstance(value, str) and len(value) > 500:
                item[key] = value[:500]
        if "name" in item:
            # A display name is not a path (round 5): "../../etc/passwd"
            # went out verbatim, a traversal lookalike for whoever
            # prints it. Round 11: colon (Windows ADS
            # "file.txt:stream") and trailing dots/spaces (Windows
            # strips them, changing which file the name denotes)
            # are neutralized too.
            for ch in "/:":
                item["name"] = item["name"].replace(ch, "_")
            item["name"] = item["name"].rstrip(". ") or "_"
    return clean


def run_action(client, source: str, action: str, file_id: str = "",
               query: str = "") -> dict:
    # Malformed caller types fail closed, never crash the gate:
    # int action / int file_id / bytes document all raised before.
    action = (action if isinstance(action, str) else "").strip().lower()[:50]
    try:
        file_id = file_id if isinstance(file_id, str) \
            else str(file_id or "")
    except Exception:
        file_id = ""  # hostile __str__ fails closed, never crashes
    try:
        query = query if isinstance(query, str) else str(query or "")
    except Exception:
        query = ""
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
            if isinstance(text, (bytes, bytearray)):
                text = decode_text_bytes(bytes(text))
            elif not isinstance(text, str):
                text = str(text or "")
        except Exception:
            error = "file not found or unreadable"
    decision = decide(action, text)
    result = {"source": source, "decision": decision.as_dict()}
    if error:
        result["error"] = error
    elif decision.allowed:
        try:
            if action == "list":
                result["entries"] = sanitize_entries(client.list_folder())
            elif action == "search":
                result["entries"] = sanitize_entries(
                    client.search(query[:500]))
            elif action == "summarize":
                result["summary"] = summarize(text)
            elif action == "draft_reply":
                result["draft"] = draft_reply(text)
        except Exception:
            result["error"] = "connector request failed"
    try:
        # Search queries are audited (redacted/capped by _clean like
        # every field, round 6): substring-probing a planted secret
        # through search is otherwise invisible in the trail.
        AUDIT.record("action", action=action, allowed=decision.allowed,
                     source=source, file_id=resolved or file_id[:200],
                     injection_hints=decision.injection_hints,
                     **({"query": query[:500]}
                        if action == "search" else {}))
    except Exception:
        # Fail closed: an allowed action whose audit write failed must
        # not hand back document data unaudited. A denial is safe to
        # return as-is.
        if decision.allowed:
            return {"source": source, "decision": decision.as_dict(),
                    "error": "audit log unavailable"}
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

    _MAX_IPS = 4096

    def blocked(self, ip: str) -> bool:
        now = time.monotonic()
        with self._lock:
            # Round 12: never insert on a mere check — 20k
            # distinct IPs asking once grew the table to ~9.4k
            # empty entries that only fail() ever pruned.
            hits = [t for t in self._fails.get(ip, [])
                    if now - t < self.window]
            if hits:
                self._fails[ip] = hits
            else:
                self._fails.pop(ip, None)
            return len(hits) >= self.limit

    def fail(self, ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            # Bound memory: a flood from many source IPs must not grow
            # the table forever (entries were only pruned per-IP).
            # Round 13: eviction is O(1) from the oldest-inserted
            # end. The old full-table prune + stalest scan ran on
            # every new IP once the table was full, so the flood
            # it bounded also made each fail() O(table) — the
            # 10k-IP bounds test took ~15s.
            if ip not in self._fails and \
                    len(self._fails) >= self._MAX_IPS:
                del self._fails[next(iter(self._fails))]
            hits = [t for t in self._fails.get(ip, [])
                    if now - t < self.window]
            # Per-IP list cap: past the limit, more timestamps
            # change nothing but memory.
            if len(hits) < self.limit:
                hits.append(now)
            self._fails[ip] = hits

    def succeed(self, ip: str) -> None:
        with self._lock:
            self._fails.pop(ip, None)


_LOOPBACK_BINDS = {"127.0.0.1", "::1", "localhost"}


def _open_demo_allowed(source: str, access_token: str, bind: str,
                       allow_open: bool) -> bool:
    """Tokenless serving is only for the bundled mock on loopback.
    A real connector, or any non-loopback bind, requires a token —
    unless the operator explicitly opted into a public demo."""
    if access_token or allow_open:
        return True
    return source == "mock" and bind in _LOOPBACK_BINDS


def serve(port: int = 8080, bind: str | None = None) -> None:
    client, source = get_client()
    access_token = os.environ.get("GATEKEEPER_ACCESS_TOKEN", "").strip()
    allow_open = os.environ.get("GATEKEEPER_ALLOW_OPEN", "") == "1"
    bind = bind or os.environ.get("GATEKEEPER_BIND", "").strip() \
        or "127.0.0.1"
    if not _open_demo_allowed(source, access_token, bind, allow_open):
        raise SystemExit(
            "refusing to serve tokenless: "
            + ("a real Box connector is connected" if source != "mock"
               else f"bind {bind} is not loopback")
            + ". Set GATEKEEPER_ACCESS_TOKEN, or GATEKEEPER_ALLOW_OPEN=1 "
              "for an explicitly public demo.")
    if not access_token:
        print("[serve] WARNING: tokenless open demo mode "
              f"(source={source}, bind={bind})", file=sys.stderr)
    throttle = _AuthThrottle()
    # Round 13: per-IP rate limit on /api/* (240/min). The auth
    # throttle only counted failed logins; in the open demo an
    # unauthenticated flood could hammer summarize (Box reads +
    # an fsync'd audit append per request) and /api/audit
    # (full-chain verify) without bound. 240/min is far above
    # demo/acceptance traffic.
    rate = _AuthThrottle(limit=240, window=60.0)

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
            # Compare as bytes: compare_digest(str, str) raises TypeError
            # on non-ASCII, so a Bearer header with é bytes (or a
            # non-ASCII configured token) crashed the handler thread.
            return hmac.compare_digest(supplied.encode("utf-8", "replace"),
                                       access_token.encode("utf-8"))

        def _host_ok(self) -> bool:
            # DNS-rebinding guard for the tokenless loopback demo: a
            # malicious site resolving to 127.0.0.1 arrives with its own
            # Host header. Token mode and explicit public demos skip it.
            if access_token or allow_open or bind not in _LOOPBACK_BINDS:
                return True
            host = self.headers.get("Host", "").strip().lower()
            if host.startswith("["):
                host = host.split("]", 1)[0] + "]"
            else:
                host = host.split(":", 1)[0]
            return host in ("localhost", "127.0.0.1", "[::1]")

        def do_GET(self):  # noqa: N802
            from urllib.parse import parse_qs, urlparse
            if len(self.path) > 4096:
                return self._json({"error": "request too long"}, 414)
            # Reject matrix-param smuggling (/api/act;.css): urlparse would
            # silently strip ";.css" and route it as /api/act, which can
            # disagree with a reverse proxy's path ACL.
            if ";" in self.path.split("?", 1)[0]:
                return self._json({"error": "not found"}, 404)
            if not self._host_ok():
                return self._json({"error": "forbidden host"}, 403)
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path == "/":
                return self._send(200, PAGE.encode(),
                                  "text/html; charset=utf-8")
            if not u.path.startswith("/api/"):
                return self._json({"error": "not found"}, 404)
            # HEAD must not execute actions (it used to run summarize/
            # list and write audit entries with the body suppressed).
            if self.command == "HEAD" and u.path not in (
                    "/api/proof", "/api/audit"):
                return self._json({"error": "method not allowed"}, 405)
            ip = self.client_address[0]
            if access_token and not self._authorized():
                if throttle.blocked(ip):
                    time.sleep(0.25)  # slow online guessing
                    return self._json({"error": "too many attempts"}, 429)
                throttle.fail(ip)
                return self._json({"error": "unauthorized"}, 401)
            throttle.succeed(ip)
            if rate.blocked(ip):
                return self._json({"error": "too many requests"}, 429)
            rate.fail(ip)  # counts this request toward the window
            # Fixed-action endpoints ignore any ?action= override; only
            # /api/act takes the action from the caller (still gated).
            fixed = {"/api/list": "list", "/api/search": "search",
                     "/api/summarize": "summarize"}
            if u.path in fixed or u.path == "/api/act":
                action = fixed.get(u.path, q.get("action", ""))
                try:
                    c, s = get_client()
                    # Per-request re-check: a connector that connected
                    # after startup must not inherit the open demo.
                    if not _open_demo_allowed(s, access_token, bind,
                                              allow_open):
                        return self._json(
                            {"error": "access token required: real "
                                      "connector connected"}, 503)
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
        do_OPTIONS = do_TRACE = do_CONNECT = _method_not_allowed
        do_HEAD = do_GET

        def log_message(self, *args):  # keep demo output clean
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        # Windows SO_REUSEADDR lets another process bind the same port
        # and hijack the service; only reuse on POSIX.
        allow_reuse_address = os.name != "nt"
        address_family = socket.AF_INET6 if ":" in bind else socket.AF_INET

    print(f"Snowglobe Gatekeeper on http://{bind}:{port} (source={source})")
    Server((bind, port), Handler).serve_forever()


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
