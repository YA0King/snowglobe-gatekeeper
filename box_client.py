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


def _decode_score(text: str) -> float:
    """Plausibility of a candidate decoding: common CJK/kana/hangul
    and printable ASCII score, controls/private-use/replacement
    penalize. Used to tell UTF-16 CJK bytes from GBK bytes."""
    if not text:
        return 0.0
    score = 0.0
    for c in text:
        o = ord(c)
        if 0x4E00 <= o <= 0x9FFF or 0x3040 <= o <= 0x30FF \
                or 0xAC00 <= o <= 0xD7A3:
            score += 2
        elif 32 <= o <= 126 or c in "\t\n\r":
            score += 1
        elif o < 32 or 0x7F <= o <= 0x9F or 0xE000 <= o <= 0xF8FF \
                or o == 0xFFFD:
            score -= 3
    return score / len(text)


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
    # ISO-2022-JP/KR (round 12): ESC designator sequences are
    # valid ASCII, so strict UTF-8 "succeeded" and returned the
    # raw escape soup — scanner-blind. The designator names the
    # encoding outright.
    if b"\x1b$)C" in raw:
        return raw.decode("iso2022_kr", errors="replace")
    if any(seq in raw for seq in (b"\x1b$B", b"\x1b$@", b"\x1b(J",
                                   b"\x1b(I", b"\x1b$D")):
        return raw.decode("iso2022_jp", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    # Round 11 parser differentials. BOM-less UTF-16 CJK has almost
    # no NUL bytes (both bytes of a CJK codepoint are non-zero), so
    # the parity check above missed it and GB18030/latin-1 turned
    # it to garbage the scanner could not read. Compare candidate
    # decodings by plausibility; GBK text byte-swapped into UTF-16
    # lands in hangul/private ranges and scores far below the
    # correct GB18030 reading, so benign GBK is not stolen.
    gb_text = None
    try:
        gb_text = raw.decode("gb18030")
    except UnicodeDecodeError:
        pass
    if len(raw) >= 8 and len(raw) % 2 == 0:
        best = max((raw.decode(enc, errors="replace")
                    for enc in ("utf-16-le", "utf-16-be")),
                   key=_decode_score)
        if _decode_score(best) >= 1.2 and (
                gb_text is None
                or _decode_score(best) > _decode_score(gb_text) + 0.5):
            return best
    if gb_text is not None:
        # Shift-JIS Japanese: kana are a strong signal GB18030
        # cannot produce from these bytes (it yields rare kanji
        # mojibake); GBK Chinese decoded as Shift-JIS fails strict
        # or yields halfwidth kana, not full kana.
        # EUC-JP shares the kana rule (round 12): its GB18030
        # reading keeps the kana but mangles every kanji.
        jp_candidates = []
        for enc in ("shift_jis", "euc_jp"):
            try:
                jp_candidates.append(raw.decode(enc))
            except UnicodeDecodeError:
                pass
        for cand in jp_candidates:
            kana = sum(0x3040 <= ord(c) <= 0x30FF for c in cand)
            if kana >= 3 and kana / max(1, len(cand)) >= 0.15:
                return cand
        # Big5 traditional Chinese (round 12): strict decode and
        # a clear plausibility margin over the GB18030 reading,
        # so simplified GBK (whose Big5 reading scores close) is
        # not stolen.
        try:
            big5 = raw.decode("big5")
        except UnicodeDecodeError:
            big5 = None
        if big5 is not None and \
                _decode_score(big5) > _decode_score(gb_text) + 0.5:
            return big5
        # EUC-KR Korean vs GBK Chinese is genuinely ambiguous by
        # charset statistics (each decodes as the other's script),
        # so let the gate decide: if the EUC-KR reading carries a
        # flagged phrase or a secret the GB18030 reading hides,
        # return it so redaction/scanning can act. Benign Korean
        # summaries may still mojibake — a quality residual, not a
        # leak.
        try:
            euckr = raw.decode("euc_kr")
        except UnicodeDecodeError:
            euckr = None
        if euckr is not None and euckr != gb_text:
            hangul = sum(0xAC00 <= ord(c) <= 0xD7A3 for c in euckr)
            non_ascii = sum(ord(c) > 127 for c in euckr)
            try:
                from agent import redact, scan

                def _flagged(t: str) -> bool:
                    # redact() alone differing is not enough: NFKC
                    # punctuation folding differs on ordinary GBK
                    # text too. Require an actual flag/marker.
                    return bool(scan(t)) or "[REDACTED" in redact(t)
            except Exception:
                _flagged = lambda t: False  # noqa: E731
            if hangul / max(1, len(euckr)) >= 0.3 and _flagged(euckr):
                return euckr
            # Benign Korean (round 12): real EUC-KR is ~all hangul
            # among non-ASCII (ratio 1.00 measured); GBK misread
            # as EUC-KR mixes hanzi in (0.38-0.56). A flagged
            # GB18030 reading still wins — never trade a flagged
            # reading for a clean-looking one.
            if hangul >= 8 and non_ascii and \
                    hangul / non_ascii >= 0.8 and not _flagged(gb_text):
                return euckr
        return gb_text
    # Russian CP1251/KOI8-R (round 12): GB18030 fails on these
    # bytes and latin-1 mojibake blinded the scanner. Both
    # single-byte Cyrillic encodings decode any bytes, so pick by
    # vowel ratio among Cyrillic letters (correct reading ~0.37
    # measured, cross-reading 0.25-0.32); a flagged reading wins
    # over the statistic. Only when Cyrillic dominates the
    # high bytes, so Western latin-1 text is not stolen.
    high = [b for b in raw if b >= 0x80]
    # Adjacency: Cyrillic words are runs of high bytes; Western
    # accents are isolated single high bytes between ASCII letters
    # (café), and cp1251 maps every one of them to a Cyrillic
    # letter, so dominance alone steals latin-1 text.
    adjacent = sum(1 for i, b in enumerate(raw) if b >= 0x80 and (
        (i and raw[i - 1] >= 0x80)
        or (i + 1 < len(raw) and raw[i + 1] >= 0x80)))
    if len(high) >= 8 and adjacent >= 0.5 * len(high):
        readings = {}
        for enc in ("cp1251", "koi8_r"):
            text = raw.decode(enc)
            cyr = [c for c in text if 0x400 <= ord(c) <= 0x4FF]
            if len(cyr) >= 0.8 * len(high):
                vowels = sum(c.lower() in "аеёиоуыэюя" for c in cyr)
                readings[enc] = (vowels / max(1, len(cyr)), text)
        if readings:
            try:
                from agent import redact, scan
                for _ratio, text in readings.values():
                    if scan(text) or "[REDACTED" in redact(text):
                        return text
            except Exception:
                pass
            return max(readings.values())[1]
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
    if "%" in parts.netloc:
        # Percent-encoded host (round 12): resolvers/gateways
        # disagree on %65vil.example vs evil.example, and an
        # encoded @ or : in the netloc re-splits userinfo/host.
        raise ConnectorNotReady("gateway URL host contains '%'")
    if re.search(r"%(?:[01][0-9a-f]|7f)", parts.path, re.I):
        # Encoded control chars in the base path (%00/%0a…):
        # a gateway that decodes before routing/logging sees a
        # different path than the one validated here.
        raise ConnectorNotReady(
            "gateway URL path contains encoded control characters")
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
            any(enc in lowered for enc in
                ("%2e", "%2f", "%5c",
                 # Round 11: double-encoded separators (%252e…)
                 # and encoded delimiters (%3b matrix, %3f query,
                 # %23 fragment, %26 &) — a gateway that decodes
                 # twice or splits on the decoded form routes the
                 # appended allowlisted path somewhere else.
                 "%252e", "%252f", "%255c",
                 "%3b", "%3f", "%23", "%26")):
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
        # Round 11: parse_qs drops valueless keys by default, so
        # "?query=x&admin" passed the key allowlist while the
        # gateway still received the admin flag; ";" is a param
        # separator on some servers but not to parse_qs; and
        # limit/type values were unbounded (limit=999999,
        # type=folder broadened the read past what this client
        # itself ever sends).
        query = urllib.parse.parse_qs(new.query,
                                      keep_blank_values=True)
        fields_ok = all(
            set(v.split(",")) <= self._FIELD_NAMES
            for v in query.get("fields", []))
        limit_ok = all(v.isdigit() and v.isascii()
                       and 1 <= int(v) <= 1000
                       for v in query.get("limit", []))
        type_ok = all(v == "file" for v in query.get("type", []))
        query_ok = all(len(v) <= 500
                       for v in query.get("query", []))
        if (new.scheme, new.netloc) != (old.scheme, old.netloc) or \
                new.username or new.password or new.fragment or \
                ";" in new.query or \
                not _ALLOWED_PATH.fullmatch(suffix) or \
                not set(query) <= self._QUERY_KEYS or not fields_ok \
                or not limit_ok or not type_ok or not query_ok:
            raise urllib.error.HTTPError(
                req.full_url, code,
                "redirect outside the read-only allowlist refused",
                headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_MARKER_RE = re.compile(r"\[REDACTED[^\]]*\]", re.I)


def _strip_markers(text: str) -> str:
    """Redacted text with the redaction markers themselves removed.
    Round 11: searching "redacted" matched the [REDACTED_…] marker
    and confirmed a document holds a secret, even though the
    "[redacted" query was already refused. Benign uses of the word
    in the document still match."""
    return _MARKER_RE.sub(" ", text)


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

    @staticmethod
    def _loads(raw: bytes):
        """Gateway JSON, fail-closed. Round 13: a deeply nested
        payload raised RecursionError and a 100k-digit integer
        raised ValueError out of list_folder/search — callers
        catch generic Exception, but a hostile gateway should
        surface as one clean connector error, not a crash type
        that depends on the payload shape."""
        try:
            return json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise ValueError("gateway returned invalid JSON") from exc

    def list_folder(self, folder_id: str = "0", limit: int = 50) -> list[dict]:
        if not str(folder_id).isdigit() or not str(folder_id).isascii():
            raise PermissionError(f"folder_id {folder_id!r} is not a Box id")
        data = self._loads(self._get(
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
        data = self._loads(self._get(
            "/2.0/search",
            {"query": q, "type": "file",
             "fields": "type,id,name,size,modified_at",
             "limit": limit}))
        verified = []
        # Round 11: a hostile/broken gateway returning 1000 entries
        # for a limit=20 search caused 1000 content reads. Only
        # the requested limit is ever verified/returned.
        for entry in self._entries(data)[:limit]:
            name = _strip_markers(
                redact(str(entry.get("name", "")))).casefold()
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
            haystack = _strip_markers(redact(text)).casefold()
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

    # Anything that could make redact() *create* a query substring
    # that is not already in the raw text: percent/HTML/escape/
    # quoted-printable/UTF-7 decoding, NFKC/fullwidth/confusable
    # folding and invisible removal (all non-ASCII or control).
    # Non-ASCII ranges are scoped to characters redact() can
    # fold/remove into different text (accents, confusables,
    # fullwidth, invisibles, combining marks); ordinary CJK /
    # kana / Hangul prose does not make every file a candidate.
    _DECODE_TRIGGER = re.compile(
        r"%[0-9a-fA-F]{2}|&(?:#\d+|#[xX][0-9a-fA-F]+|[A-Za-z]+);"
        r"|\\.|=[0-9A-Fa-f]{2}|\+[A-Za-z0-9+/]{8,}"
        r"|[\x00-\x08\x0b-\x1f\x7f-\u052f\u115f\u1160\u17b4\u180e"
        r"\u200b-\u202e\u2060-\u206f\u20d0-\u20f0\u2800\u3164"
        r"\ua730-\ua7ff\uf900-\ufaff\uff00-\uffef\ufff0-\ufffc"
        r"\U0001f150-\U0001f189\U0001f1e6-\U0001f1ff"
        r"\U000e0000-\U000e01ef]")

    # Definite secret spans (round 16): strict subsets of the
    # redact() patterns. A query occurrence wholly inside one
    # of these spans is certainly redacted away, so a field
    # whose every query occurrence is covered (and which has
    # no decode trigger that could create the query elsewhere)
    # is raw-only without paying redact() — a flood of
    # distinct label-value files no longer hides a later
    # genuine hit behind the verified bound.
    _DEFINITE_SPANS = (
        (re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|token|"
            r"api[_-]?key|access[_-]?key|private[_-]?key|"
            r"client[_-]?secret|session|cookie|credential)"
            r"\s*[:=]\s*['\"]?([^\s'\"]{6,})"), 1),
        (re.compile(
            r"(?i)\b(?:password|secret|token|api[_-]?key)"
            r"\s+is\s+['\"]?([^\s'\"]{6,})"), 1),
        (re.compile(
            r"(?i)[\(\[\{<](?:password|secret|token)"
            r"[\)\]\}>]\s*[:=]?\s*([^\s]{6,})"), 1),
        (re.compile(
            r"(?i)\b(?:sk|gh[pousr]|hf|gsk|xai|glpat|npm|"
            r"pypi|akia|github_pat)[-_][A-Za-z0-9_-]{12,}"), 0),
        (re.compile(
            r"(?i)\b(?:bearer|basic)\s+"
            r"([A-Za-z0-9._~+/=-]{8,})"), 1),
        (re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
            r"(?:\.[A-Za-z0-9_-]*)?"), 0),
        (re.compile(r"://[^\s/@:]+:([^\s/@]{6,})@"), 1),
        (re.compile(r"\b\d{13,}\b"), 0),
    )

    def _definite_raw_only(self, field: str, q: str) -> bool:
        lowered = field.casefold()
        if q not in lowered:
            return False
        if self._DECODE_TRIGGER.search(field):
            return False
        pos, seen = 0, 0
        while True:
            pos = lowered.find(q, pos)
            if pos < 0:
                return seen > 0
            seen += 1
            if seen > 64:
                return False
            start = max(0, pos - 80)
            window = field[start:pos + len(q) + 80]
            offset = pos - start
            covered = False
            for pat, group in self._DEFINITE_SPANS:
                for m in pat.finditer(window):
                    if m.start(group) <= offset and \
                            offset + len(q) <= m.end(group):
                        covered = True
                        break
                if covered:
                    break
            if not covered:
                return False
            pos += max(1, len(q))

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
        if limit == 0:
            return []
        # Round 13: raw-substring prefilter instead of the round-12
        # 2000-file scan cap (a match past 2000 files was missed).
        # Redaction only deletes spans (markers strip to a space)
        # or decodes; so when a field carries no decode trigger,
        # a query match in its redacted form implies every
        # space-separated chunk of the query already occurs in
        # the raw field. Only candidates pay redact(); the scan
        # itself is C substring search. Round 14: the verified
        # bound is now 10000 candidates AND 2M verified chars
        # (was a flat 2000 candidates, so 2001 tiny raw-only
        # matches hid a later genuine hit; the char budget is
        # what bounds redact() cost on large files). Round 15:
        # redacted candidate text is cached per search and a
        # cache hit does not count against the verified bound,
        # so a flood of identical raw-only candidates (10001
        # copies of the same file) no longer hides a later
        # genuine hit — verifying the same text again costs
        # nothing and proves nothing new. Round 16: distinct
        # raw-only floods are cheap-rejected when every query
        # occurrence sits inside a definite secret span (label
        # values, strong-prefix tokens, Bearer/JWT/URL-cred/
        # digit runs), and the bounds rise to 25000 verified
        # candidates / 4M verified chars / 250k files / 50M
        # prefiltered chars. Remaining bound: a genuine hit
        # after 25000 distinct exotic raw-only candidates
        # (not definite-span shaped) or 4M distinct verified
        # chars can still be missed.
        chunks = [c for c in q.split(" ") if c] or [q]

        def candidate(field: str) -> bool:
            lowered = field.casefold()
            return all(c in lowered for c in chunks) or \
                bool(self._DECODE_TRIGGER.search(field))

        redact_cache: dict[str, str] = {}

        def redacted(field: str) -> str:
            cached = redact_cache.get(field)
            if cached is None:
                cached = _strip_markers(redact(field)).casefold()
                if len(redact_cache) < 20_000:
                    redact_cache[field] = cached
            return cached

        hits = []
        scanned_files = scanned_chars = verified = 0
        verified_chars = 0
        # Snapshot: a concurrent mutation of the files dict
        # raised RuntimeError mid-search (round 16).
        for fid, text in list(self._files.items()):
            if len(hits) >= limit or scanned_files >= 250_000 \
                    or scanned_chars >= 50_000_000 \
                    or verified >= 25_000 \
                    or verified_chars >= 4_000_000:
                break
            scanned_files += 1
            if not isinstance(text, str):
                try:
                    text = str(text)
                except Exception:
                    continue
            scanned_chars += len(text)
            name = fid if "." in fid else f"{fid}.txt"
            name_candidate = candidate(name)
            text_candidate = candidate(text)
            if not (name_candidate or text_candidate):
                continue
            name_possible = name_candidate and not \
                self._definite_raw_only(name, q)
            text_possible = text_candidate and not \
                self._definite_raw_only(text, q)
            if not (name_possible or text_possible):
                continue
            if text_possible and text not in redact_cache:
                verified += 1
                verified_chars += len(name) + len(text)
            # A non-candidate field cannot contain q after
            # redaction (the prefilter argument above), so only
            # candidate fields pay redact().
            if (name_possible and q in redacted(name)) or \
                    (text_possible and q in redacted(text)):
                hits.append({"type": "file", "id": fid,
                             "name": name, "size": len(text)})
        return hits

    def read_file_text(self, file_id: str, max_bytes: int = 200_000) -> str:
        return self._files[file_id][:_clamp_bytes(max_bytes)]
