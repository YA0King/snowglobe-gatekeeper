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
import urllib.parse
import urllib.request

# Box read endpoints this agent may ever touch (paths appended to gateway).
_ALLOWED_PATH = re.compile(
    r"^/2\.0/(folders/\d+/items|files/\d+|files/\d+/content|search)$")


class ConnectorNotReady(RuntimeError):
    """Box connector missing/restricted — carries the admin next step."""


def discover_gateway(provider: str = "box") -> str:
    """Resolve gateway_base_url via env override or sprite-env discovery."""
    override = os.environ.get("BOX_GATEWAY_BASE_URL", "").strip()
    if override:
        return override.rstrip("/")
    try:
        out = subprocess.run(
            ["sprite-env", "connectors", "find", provider],
            capture_output=True, text=True, timeout=20, check=False)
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
    match = data.get("match")
    connector = data.get("connector") or {}
    if match == "connected" and connector.get("gateway_base_url"):
        return connector["gateway_base_url"].rstrip("/")
    raise ConnectorNotReady(
        f"Box connector match={match!r}; next_step: "
        f"{data.get('next_step') or connector.get('access_reason') or 'ask an org admin to connect Box and grant this Sprite access, then re-run find'}")


class BoxGatewayClient:
    """Read-only Box client that talks to the connector gateway."""

    def __init__(self, gateway_base_url: str | None = None, opener=None):
        self.base = (gateway_base_url or discover_gateway()).rstrip("/")
        self._opener = opener or urllib.request.urlopen

    def _get(self, path: str, params: dict | None = None) -> bytes:
        if not _ALLOWED_PATH.match(path):
            raise PermissionError(
                f"path {path!r} is outside the read-only allowlist")
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url, method="GET",
                                     headers={"Accept": "application/json"})
        # Deliberately no Authorization header: the gateway adds the credential.
        with self._opener(req, timeout=30) as resp:
            return resp.read()

    def list_folder(self, folder_id: str = "0", limit: int = 50) -> list[dict]:
        data = json.loads(self._get(
            f"/2.0/folders/{folder_id}/items",
            {"fields": "type,id,name,size,modified_at", "limit": limit}))
        return data.get("entries", [])

    def search(self, query: str, limit: int = 20) -> list[dict]:
        data = json.loads(self._get(
            "/2.0/search",
            {"query": query, "type": "file",
             "fields": "type,id,name,size,modified_at", "limit": limit}))
        return data.get("entries", [])

    def read_file_text(self, file_id: str, max_bytes: int = 200_000) -> str:
        raw = self._get(f"/2.0/files/{file_id}/content")
        return raw[:max_bytes].decode("utf-8", errors="replace")


class MockBoxClient:
    """Local demo double with the same interface. Clearly labelled mock:
    used only when no connector is available, never passed off as real Box."""

    is_mock = True

    def __init__(self, files: dict[str, str]):
        self._files = files  # id -> text; name derived from first line

    def list_folder(self, folder_id: str = "0", limit: int = 50) -> list[dict]:
        return [{"type": "file", "id": fid, "name": f"{fid}.txt",
                 "size": len(text)} for fid, text in
                list(self._files.items())[:limit]]

    def search(self, query: str, limit: int = 20) -> list[dict]:
        q = query.lower()
        return [e for e in self.list_folder(limit=10_000)
                if q in self._files[e["id"]].lower()][:limit]

    def read_file_text(self, file_id: str, max_bytes: int = 200_000) -> str:
        return self._files[file_id][:max_bytes]
