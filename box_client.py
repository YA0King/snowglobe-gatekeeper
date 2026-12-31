"""Box access through the Sprites connector gateway — never with a token.

Per Fly.io docs (Sprites 2): inside the Sprite run
``sprite-env connectors find box``; when ``match == "connected"`` the reply
carries ``connector.gateway_base_url``. Call that URL with NO Authorization
header: the gateway identifies the calling Sprite and attaches the stored
credential itself. The Sprite only ever knows the gateway URL.

This client is read-only by construction: it only issues GETs against an
allowlist of Box read paths, so even a fully prompt-injected agent cannot
delete, move, share or upload through it.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

# Box read endpoints this agent may ever touch (paths appended to gateway).
# fullmatch + ASCII [0-9] only: re "$" also matches before a trailing
# newline, and \d matches non-ASCII digits (١٢٣, １２３) that a gateway
# might normalize into a different id than the one checked here.
_ALLOWED_PATH = re.compile(
    r"/2\.0/(folders/[0-9]+/items|files/[0-9]+|files/[0-9]+/content|search)")
_PROVIDER = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
_MAX_RESPONSE = 5_000_000


def _clamp_bytes(max_bytes) -> int:
    """max_bytes as a safe slice bound: float/str/inf used to crash
    read_file_text with TypeError/OverflowError."""
    try:
        return max(0, min(int(max_bytes), _MAX_RESPONSE))
    except (TypeError, ValueError, OverflowError):
        return 200_000


class ConnectorNotReady(RuntimeError):
    """Box connector missing/restricted — carries the admin next step."""


def decode_text_bytes(raw: bytes) -> str:
    """Decode a document's bytes. Windows-era Chinese documents are often
    GBK/GB18030 or UTF-16 (Notepad); decoding those as UTF-8-with-replace
    destroyed the text and blinded the injection scanner to Chinese
    instruction phrases. Order: BOM-marked encodings, strict UTF-8,
    strict GB18030, then UTF-8 with replacement."""
    for bom, enc in ((b"\xff\xfe\x00\x00", "utf-32"),
                     (b"\x00\x00\xfe\xff", "utf-32"),
                     (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"),
                     (b"\xef\xbb\xbf", "utf-8-sig")):
        if raw.startswith(bom):
            return raw.decode(enc, errors="replace")
    # BOM-less UTF-16 (ASCII-heavy): NULs pile up on one byte parity.
    # Without this the text decoded to garbage and the scanner was blind.
    if len(raw) >= 8 and b"\x00" in raw:
        even, odd = raw[0::2], raw[1::2]
        if odd.count(0) > len(odd) * 0.3 and even.count(0) < len(even) * 0.05:
            return raw.decode("utf-16-le", errors="replace")
        if even.count(0) > len(even) * 0.3 and odd.count(0) < len(odd) * 0.05:
            return raw.decode("utf-16-be", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        return raw.decode("gb18030")
    except UnicodeDecodeError:
        # Latin-1 never fails and preserves Western text (café) that
        # UTF-8-with-replacement used to mangle into U+FFFD.
        return raw.decode("latin-1")


def _validate_gateway(url: str) -> str:
    """Only http(s) gateway URLs. Without this, a file:// base turned
    read_file_text into a local-file read, and ftp/data schemes were
    equally reachable through urllib."""
    if any(ord(c) <= 0x20 or ord(c) == 0x7f for c in url) or "\\" in url:
        raise ConnectorNotReady("gateway URL contains whitespace/control/backslash")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ConnectorNotReady(
            f"gateway URL must be http(s) with a host, got scheme "
            f"{parts.scheme!r}")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConnectorNotReady(
            "gateway URL must not carry credentials, query or fragment")
    try:
        _ = parts.port  # raises on :99999 / :abc, accepted before
    except ValueError as exc:
        raise ConnectorNotReady(f"gateway URL has invalid port: {exc}") from exc
    if ";" in parts.path:
        # Matrix params: servers disagree on /box;param/2.0/… routing.
        raise ConnectorNotReady("gateway URL path contains ';'")
    # Dot segments / encoded separators in the base path would let the
    # appended allowlisted path resolve somewhere else entirely
    # (http://gw/../admin + /2.0/…), on some servers differently than here.
    lowered = parts.path.lower()
    if any(seg in (".", "..") for seg in parts.path.split("/")) or \
            any(enc in lowered for enc in ("%2e", "%2f", "%5c")):
        raise ConnectorNotReady("gateway URL path contains dot/encoded segments")
    return url.rstrip("/")


def discover_gateway(provider: str = "box") -> str:
    """Resolve gateway_base_url via env override or sprite-env discovery."""
    if not _PROVIDER.fullmatch(provider or ""):
        raise ConnectorNotReady(f"invalid connector provider {provider!r}")
    override = os.environ.get("BOX_GATEWAY_BASE_URL", "").strip()
    if override:
        return _validate_gateway(override)
    try:
        out = subprocess.run(
            ["sprite-env", "connectors", "find", provider],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=20, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ConnectorNotReady("sprite-env discovery timed out") from exc
    except FileNotFoundError as exc:
        raise ConnectorNotReady(
            "sprite-env not found: run inside a Sprite, or set "
            "BOX_GATEWAY_BASE_URL for local testing") from exc
    try:
        data = json.loads(out.stdout)
    except json.JSONDecodeError as exc:
        # Never echo raw discovery output: it may carry sensitive text.
        raise ConnectorNotReady(
            f"sprite-env connectors find {provider} returned no JSON") from exc
    if not isinstance(data, dict):
        raise ConnectorNotReady(
            f"sprite-env connectors find {provider} returned "
            f"{type(data).__name__}, expected an object")
    match = data.get("match")
    connector = data.get("connector") or {}
    if not isinstance(connector, dict):
        connector = {}
    if match == "connected" and connector.get("gateway_base_url"):
        return _validate_gateway(str(connector["gateway_base_url"]))
    raise ConnectorNotReady(
        f"Box connector match={match!r}; next_step: "
        f"{data.get('next_step') or connector.get('access_reason') or 'ask an org admin to connect Box and grant this Sprite access, then re-run find'}")


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to a path this client could have requested
    directly: same scheme+host, under the gateway base path, matching the
    read-only allowlist, with only the query params the client itself
    sends. Same-host alone was not enough — a gateway 302 to
    /admin/…, another connector's path, or /2.0/files/<id>/trash was
    followed happily, turning the read-only client into an SSRF oracle
    inside the gateway host."""

    _QUERY_KEYS = {"fields", "limit", "query", "type"}
    _FIELD_NAMES = {"type", "id", "name", "size", "modified_at"}

    def __init__(self, base_path: str = ""):
        super().__init__()
        self.base_path = base_path.rstrip("/")

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        # Relative Location headers are normal gateway behaviour; resolve
        # against the request URL first, then validate the absolute form.
        newurl = urllib.parse.urljoin(req.full_url, newurl)
        new = urllib.parse.urlsplit(newurl)
        base = self.base_path
        if not base:
            # Derive the gateway prefix from the original request path.
            m = re.search(r"(/2\.0/(?:folders/[0-9]+/items|files/[0-9]+"
                          r"(?:/content)?|search))$", old.path)
            base = old.path[:m.start()] if m else ""
        suffix = new.path[len(base):] if new.path.startswith(base + "/") \
            else ""
        query = urllib.parse.parse_qs(new.query)
        fields_ok = all(
            set(v.split(",")) <= self._FIELD_NAMES
            for v in query.get("fields", []))
        if (new.scheme, new.netloc) != (old.scheme, old.netloc) or \
                new.username or new.password or new.fragment or \
                not _ALLOWED_PATH.fullmatch(suffix) or \
                not set(query) <= self._QUERY_KEYS or not fields_ok:
            raise urllib.error.HTTPError(
                req.full_url, code,
                "redirect outside the read-only allowlist refused",
                headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class BoxGatewayClient:
    """Read-only Box client that talks to the connector gateway."""

    def __init__(self, gateway_base_url: str | None = None, opener=None):
        self.base = _validate_gateway(gateway_base_url or discover_gateway())
        self._opener = opener or urllib.request.build_opener(
            _SameHostRedirect(
                urllib.parse.urlsplit(self.base).path)).open

    def _get(self, path: str, params: dict | None = None) -> bytes:
        if not _ALLOWED_PATH.fullmatch(path):
            raise PermissionError(
                f"path {path!r} is outside the read-only allowlist")
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, method="GET",
                                     headers={"Accept": "application/json"})
        # Deliberately no Authorization header: the gateway adds the credential.
        with self._opener(req, timeout=30) as resp:
            # Bounded read: a hostile/broken gateway must not OOM the agent
            # (read_file_text used to truncate only after reading it all).
            raw = resp.read(_MAX_RESPONSE + 1)
            if len(raw) > _MAX_RESPONSE:
                raise ValueError(
                    f"gateway response exceeds {_MAX_RESPONSE} bytes")
            return raw

    @staticmethod
    def _clamp_limit(limit: int) -> int:
        try:
            return max(1, min(int(limit), 1000))
        except (TypeError, ValueError, OverflowError):
            return 50

    @staticmethod
    def _entries(data) -> list[dict]:
        entries = data.get("entries", []) if isinstance(data, dict) else []
        if not isinstance(entries, list):
            return []
        # A hostile/broken gateway returning non-dict entries used to
        # crash name resolution; only dict entries are real entries.
        return [e for e in entries[:1000] if isinstance(e, dict)]

    def list_folder(self, folder_id: str = "0", limit: int = 50) -> list[dict]:
        if not str(folder_id).isdigit() or not str(folder_id).isascii():
            raise PermissionError(f"folder_id {folder_id!r} is not a Box id")
        data = json.loads(self._get(
            f"/2.0/folders/{folder_id}/items",
            {"fields": "type,id,name,size,modified_at",
             "limit": self._clamp_limit(limit)}))
        return self._entries(data)

    def search(self, query: str, limit: int = 20) -> list[dict]:
        # Round 6: Box searches server-side over raw content, so a
        # hit/no-hit answer was an oracle for substrings of a planted
        # secret even though results are sanitized (the Mock client
        # was fixed in round 5 by matching redacted text; the real
        # gateway cannot be told to do that). Tighten code-side:
        # every returned hit must be reproducible from redacted text
        # — all query terms present in the redacted file name, or in
        # the redacted content (read back, capped). A hit that only
        # matches inside a redacted secret, an unreadable/binary
        # file, or content past the read cap is dropped (fail
        # closed). Costs up to `limit` extra reads, so the gateway
        # search limit is capped at 20. Residual: hit timing/count
        # before filtering is not observable to the caller, but a
        # term that appears both in a secret and in benign text
        # still hits — that confirms the benign occurrence only.
        from agent import redact

        q = str(query)[:500]
        if "[redacted" in q.casefold():
            return []  # probing for redaction markers = secret presence
        terms = re.findall(r"[^\W_]+", q.casefold())
        if not terms:
            return []
        limit = min(self._clamp_limit(limit), 20)
        data = json.loads(self._get(
            "/2.0/search",
            {"query": q, "type": "file",
             "fields": "type,id,name,size,modified_at",
             "limit": limit}))
        verified = []
        for entry in self._entries(data):
            name = redact(str(entry.get("name", ""))).casefold()
            if all(t in name for t in terms):
                verified.append(entry)
                continue
            file_id = str(entry.get("id", ""))
            if not (file_id.isdigit() and file_id.isascii()):
                continue
            try:
                text = self.read_file_text(file_id, max_bytes=100_000)
            except Exception:
                continue  # unverifiable hit: fail closed
            haystack = redact(text).casefold()
            if all(t in haystack for t in terms):
                verified.append(entry)
        return verified

    def read_file_text(self, file_id: str, max_bytes: int = 200_000) -> str:
        if not str(file_id).isdigit() or not str(file_id).isascii():
            raise PermissionError(f"file_id {file_id!r} is not a Box id")
        raw = self._get(f"/2.0/files/{file_id}/content")
        return decode_text_bytes(raw[:_clamp_bytes(max_bytes)])


class MockBoxClient:
    """Local demo double with the same interface. Clearly labelled mock:
    used only when no connector is available, never passed off as real Box."""

    is_mock = True

    def __init__(self, files: dict[str, str]):
        self._files = files  # id -> text; name derived from first line

    @staticmethod
    def _clamp(limit, default: int) -> int:
        try:
            return max(0, min(int(limit), 10_000))
        except (TypeError, ValueError, OverflowError):
            return default

    def list_folder(self, folder_id: str = "0", limit: int = 50) -> list[dict]:
        limit = self._clamp(limit, 50)
        # Ids that already carry an extension (stem-collision samples keyed
        # by full filename) keep it; bare stems get .txt.
        return [{"type": "file", "id": fid,
                 "name": fid if "." in fid else f"{fid}.txt",
                 "size": len(text)} for fid, text in
                list(self._files.items())[:limit]]

    def search(self, query: str, limit: int = 20) -> list[dict]:
        # Match against redacted text only (round 5): matching raw
        # content made search an oracle — querying substrings of a
        # planted secret confirmed it piece by piece even though the
        # secret itself was never returned. Round 6: also refuse
        # redaction-marker queries ("[REDACTED"), which confirmed
        # that a document contains a secret at all; the real gateway
        # client now post-filters hits the same way (see above).
        from agent import redact

        q = str(query).casefold()
        if not q or "[redacted" in q:
            return []
        limit = self._clamp(limit, 20)
        return [e for e in self.list_folder(limit=10_000)
                if q in redact(self._files[e["id"]]).casefold()][:limit]

    def read_file_text(self, file_id: str, max_bytes: int = 200_000) -> str:
        return self._files[file_id][:_clamp_bytes(max_bytes)]
