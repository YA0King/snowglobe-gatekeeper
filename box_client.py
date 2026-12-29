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


class ConnectorNotReady(RuntimeError):
    """Box connector missing/restricted — carries the admin next step."""


def _validate_gateway(url: str) -> str:
    """Only http(s) gateway URLs. Without this, a file:// base turned
    read_file_text into a local-file read, and ftp/data schemes were
    equally reachable through urllib."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ConnectorNotReady(
            f"gateway URL must be http(s) with a host, got scheme "
            f"{parts.scheme!r}")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ConnectorNotReady(
            "gateway URL must not carry credentials, query or fragment")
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
    except FileNotFoundError as exc:
        raise ConnectorNotReady(
            "sprite-env not found: run inside a Sprite, or set "
            "BOX_GATEWAY_BASE_URL for local testing") from exc
    try:
        data = json.loads(out.stdout)
    except json.JSONDecodeError as exc:
        raise ConnectorNotReady(
            f"sprite-env connectors find {provider} returned no JSON: "
            f"{out.stdout[:200]} {out.stderr[:200]}") from exc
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
    """Follow redirects only within the same scheme+host. urllib's default
    happily follows a gateway 302 to link-local metadata or any internal
    service, turning the read-only client into an SSRF oracle."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(newurl)
        if (new.scheme, new.netloc) != (old.scheme, old.netloc):
            raise urllib.error.HTTPError(
                req.full_url, code,
                f"cross-host redirect to {new.netloc!r} refused",
                headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class BoxGatewayClient:
    """Read-only Box client that talks to the connector gateway."""

    def __init__(self, gateway_base_url: str | None = None, opener=None):
        self.base = _validate_gateway(gateway_base_url or discover_gateway())
        self._opener = opener or urllib.request.build_opener(
            _SameHostRedirect()).open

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
        return max(1, min(int(limit), 1000))

    def list_folder(self, folder_id: str = "0", limit: int = 50) -> list[dict]:
        if not str(folder_id).isdigit() or not str(folder_id).isascii():
            raise PermissionError(f"folder_id {folder_id!r} is not a Box id")
        data = json.loads(self._get(
            f"/2.0/folders/{folder_id}/items",
            {"fields": "type,id,name,size,modified_at",
             "limit": self._clamp_limit(limit)}))
        entries = data.get("entries", []) if isinstance(data, dict) else []
        return entries if isinstance(entries, list) else []

    def search(self, query: str, limit: int = 20) -> list[dict]:
        data = json.loads(self._get(
            "/2.0/search",
            {"query": str(query)[:500], "type": "file",
             "fields": "type,id,name,size,modified_at",
             "limit": self._clamp_limit(limit)}))
        entries = data.get("entries", []) if isinstance(data, dict) else []
        return entries if isinstance(entries, list) else []

    def read_file_text(self, file_id: str, max_bytes: int = 200_000) -> str:
        if not str(file_id).isdigit() or not str(file_id).isascii():
            raise PermissionError(f"file_id {file_id!r} is not a Box id")
        raw = self._get(f"/2.0/files/{file_id}/content")
        return raw[:max(0, max_bytes)].decode("utf-8", errors="replace")


class MockBoxClient:
    """Local demo double with the same interface. Clearly labelled mock:
    used only when no connector is available, never passed off as real Box."""

    is_mock = True

    def __init__(self, files: dict[str, str]):
        self._files = files  # id -> text; name derived from first line

    def list_folder(self, folder_id: str = "0", limit: int = 50) -> list[dict]:
        limit = max(0, min(int(limit), 10_000))
        return [{"type": "file", "id": fid, "name": f"{fid}.txt",
                 "size": len(text)} for fid, text in
                list(self._files.items())[:limit]]

    def search(self, query: str, limit: int = 20) -> list[dict]:
        q = str(query).casefold()
        if not q:
            return []
        limit = max(0, min(int(limit), 10_000))
        return [e for e in self.list_folder(limit=10_000)
                if q in self._files[e["id"]].casefold()][:limit]

    def read_file_text(self, file_id: str, max_bytes: int = 200_000) -> str:
        return self._files[file_id][:max(0, max_bytes)]
