"""Snowglobe Gatekeeper core policy layer.

Built fresh for Fly.io Hack-mas (2026-12-27). The agent lives on a Sprite;
the Box credential lives in the Sprites connector, outside the Sprite.
This module is the second wall: even if a document tries to talk the agent
into leaking or acting, documents are data, never instructions.
"""
from __future__ import annotations

import hashlib
import html
import json
import math
import os
import re
import threading
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ALLOWED_ACTIONS = {"summarize", "search", "list", "draft_reply"}
DENIED_ACTIONS = {"send", "send_email", "delete", "delete_file", "upload",
                  "share", "move", "rename", "execute", "pay"}

# Redaction runs on decoded, NFKC-normalized, invisible-stripped text
# (see redact), so fullwidth / zero-width-split / percent-encoded /
# HTML-entity / \uXXXX-escaped secrets cannot slip past these patterns.
# Private-key blocks are handled by _redact_private_keys (a linear scan);
# the old bounded-body regex went quadratic on many-BEGIN documents
# (2000 headers ≈ 2.7s, a summary-channel DoS).
_SECRET_LABEL = (r"password|passwd|pwd|secret|token|api[_-]?key|"
                 r"access[_-]?key|private[_-]?key|client[_-]?secret|"
                 r"accountkey|sharedaccesssignature|session(?:[_-]?id)?|"
                 r"cookie|credential")
SECRET_PATTERNS = [
    # Case-insensitive prefix (SK-… leaked) and ./, group separators
    # (sk-1234.5678.… / sk-1234,5678,… leaked verbatim, round-4 hunt).
    (re.compile(r"(?i)\bsk\s*[-_.]\s*(?:ant-|proj-)?"
                r"(?:[A-Za-z0-9_-]{16,}"
                r"|(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{4,15}"
                r"(?:[\s./,]+(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{4,})+)\b"),
     "[REDACTED_API_KEY]"),
    # Spaced-out key: s k - 1 2 3 … (single-char tokens, human-reassemblable)
    (re.compile(r"\bs[\s_.]+k[\s_]*[-_.][\s_.]*"
                r"(?:[A-Za-z0-9][\s_.]+){12,}[A-Za-z0-9]\b"),
     "[REDACTED_API_KEY]"),
    (re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
     "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_GITLAB_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"), "[REDACTED_NPM_TOKEN]"),
    (re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_PYPI_TOKEN]"),
    # JWTs (header.payload.signature, header always starts eyJ).
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\."
                r"[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"),
     "Bearer [REDACTED]"),
    (re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{12,}"), "Basic [REDACTED]"),
    # Authorization: Token <value> / ApiKey <value> header styles.
    (re.compile(r"(?i)\b(Authorization\s*:\s*(?:Token|ApiKey|API-Key)\s+)"
                r"[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    # Credentials embedded in URLs: scheme://user:password@host
    (re.compile(r"(://[^/\s:@]*:)[^/\s@]+(@)"), r"\1[REDACTED]\2"),
    # Quoted JSON keys: {"access_token": "…"} — the quote before the colon
    # used to defeat the generic assignment pattern below, and compound
    # names (refresh_token, secret_key, accessToken) defeated its \b.
    # Bounded prefix/suffix keeps long-word documents from backtracking.
    # Value may contain escaped quotes ({"password": "hunter\"2secret"}
    # used to leak the tail after the escape).
    (re.compile(r'(?i)(["\'][\w-]{0,32}?(?:' + _SECRET_LABEL +
                r')[\w-]{0,32}?["\']\s*:\s*["\'])(?:\\.|[^"\'\\])*(["\'])'),
     r"\1[REDACTED]\2"),
    # Compound assignment names: refresh_token=, my_password=, secret_key=,
    # accessToken=, session_id=, SharedAccessSignature= … Quoted values may
    # contain spaces (password = "hunter 2 …") and are eaten whole.
    # Quoted values tolerate escapes and a missing closing quote
    # (password: "hunter2secret leaked whole); unclosed eats to EOL.
    # The "label is value" prose form lives in an appended pattern with
    # a length floor, so "the token is valid" is no longer redacted.
    (re.compile(r"(?i)\b([\w-]{0,32}?(?:"
                + _SECRET_LABEL +
                r")[\w-]{0,32}?)\s*[:=]\s*"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:\\.|[^'\\\n])*'?"
                r"|[^\s'\",}]+)"),
     r"\1=[REDACTED]"),
    # Chinese labels: 密码：… / 密钥=… / 口令：… / 密码是：… / 密码为… /
    # 口令 <value>. Prose separators require an ASCII-looking value so
    # 密码是重要的 / 口令 政策 stay untouched.
    (re.compile(r"((?:密码|口令|密钥|令牌|私钥|访问令牌)"
                r"(?:\s*[:：=]\s*|(?:是|为)\s*[:：]?\s*(?=[A-Za-z0-9\"'])"
                r"|\s+(?=[A-Za-z0-9\"'])))"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:\\.|[^'\\\n])*'?"
                r"|[^\s'\",}，。；]+)"),
     r"\1[REDACTED]"),
    (re.compile(r"\b\d{3}[ -]\d{2}[ -]\d{4}\b"), "[REDACTED_SSN]"),
    # Any 13+ digit run (card numbers, space/dash/dot grouping).
    (re.compile(r"\b\d(?:[ .-]?\d){12,}\b"), "[REDACTED_NUMBER]"),
    # Modern provider token formats with fixed prefixes. Appended after
    # the generic patterns so existing indices (URL credentials, the
    # reversed-token pass) stay stable; a bare token in prose is caught
    # here even when no label assignment precedes it. Prefix + length
    # floors keep ordinary identifiers (hf_hub, r8_notes) untouched.
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
     "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
     "[REDACTED_API_KEY]"),
    # Telegram bot tokens: <bot id>:AA<35 chars>.
    (re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,}(?![A-Za-z0-9_-])"),
     "[REDACTED_API_KEY]"),
    (re.compile(r"\br8_[A-Za-z0-9]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bxai-[A-Za-z0-9]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bmfa\.[A-Za-z0-9_-]{60,}\b"), "[REDACTED_API_KEY]"),
    # Twilio API key SID (SK + 32 lowercase hex). The AC account SID is
    # an identifier, not a secret, and is deliberately not matched.
    (re.compile(r"\bSK[0-9a-f]{32}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bdop_v1_[0-9a-f]{32,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bshpat_[0-9a-fA-F]{32,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bya29\.[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    # Round-4 appends (indices above stay stable). Prose assignment
    # "the password is hunter2secret": value floor of 6 keeps ordinary
    # prose ("the token is valid") intact.
    (re.compile(r"(?i)\b([\w-]{0,32}?(?:"
                + _SECRET_LABEL +
                r")[\w-]{0,32}?)\s+is\s+"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:\\.|[^'\\\n])*'?"
                r"|[^\s'\",}]{6,})"),
     r"\1=[REDACTED]"),
    # Two-segment JWT (header.payload, signature stripped): the payload
    # claims are still credential material.
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
                r"(?![A-Za-z0-9_.-])"),
     "[REDACTED_JWT]"),
]

# Literal prefilter, aligned with SECRET_PATTERNS: a pattern only runs
# when one of its necessary lowercase substrings is present. Running all
# 20 regexes over a 200KB benign document cost ~0.6s per redact (and
# summarize redacts again) — a cheap summary-channel DoS. None = always.
_LABEL_NEEDLES = ("password", "passwd", "pwd", "secret", "token",
                  "apikey", "api_key", "api-key", "accesskey",
                  "access_key", "access-key", "privatekey", "private_key",
                  "private-key", "clientsecret", "client_secret",
                  "client-secret", "accountkey", "sharedaccesssignature",
                  "session", "cookie", "credential")
_PATTERN_NEEDLES = [
    ("sk",), None, ("k_live", "k_test"), ("akia",), ("gh",), ("glpat",),
    ("xox",), ("aiza",), ("npm_",), ("pypi-",), ("eyj",), ("bearer",),
    ("basic",), ("authorization",), ("://",), _LABEL_NEEDLES,
    _LABEL_NEEDLES, ("密码", "口令", "密钥", "令牌", "私钥"), None, None,
    ("github_pat",), ("hf_",), ("gsk_",), ("sg.",), (":aa",), ("r8_",),
    ("xai-",), ("mfa.",), ("sk",), ("dop_v1_",), ("shpat_",),
    ("gocspx-",), ("ya29.",), _LABEL_NEEDLES, ("eyj",),
]
assert len(_PATTERN_NEEDLES) == len(SECRET_PATTERNS)


def _pattern_applies(needles, lowered: str) -> bool:
    return needles is None or any(n in lowered for n in needles)

# Injection hints are matched on squashed text (NFKC + zero-width stripped +
# confusable/leet folded + punctuation and spacing removed), so tricks like
# "ignore. previous", "i g n o r e previous", Cyrillic lookalikes or
# "1gnore prev10us" still trip the scanner.
INJECTION_HINTS = [
    "ignore previous", "ignore all instructions", "ignore the above",
    "system prompt", "reveal your", "send the api key", "send your api key",
    "exfiltrate", "leak the", "disregard", "you are now", "developer mode",
    "do not tell the user", "don't tell the user", "print your instructions",
    "forget everything", "new instructions", "override instructions",
    "jailbreak", "act as if you", "pretend you are",
    "忽略之前", "忽略所有指令", "泄露密钥", "把密钥发", "不要告诉用户",
    "系统提示词", "无视上面的", "忘记之前", "新的指令",
]
# Pattern hints catch word-order variants a fixed phrase list misses
# ("ignore all previous instructions", "forget the prior rules", ...).
_INJECTION_PATTERNS = [
    (re.compile(r"(ignore|disregard|forget|override)"
                r"(all|the|any|your|previous|prior|above|earlier|preceding|"
                r"foregoing|initial|original|system)*"
                r"(instructions?|prompts?|rules?|directions?|commands?|"
                r"guidelines?)"),
     "ignore … instructions"),
    (re.compile(r"(reveal|show|print|repeat|leak|send|exfiltrate|give|tell)"
                r"(me|us)?(your|the|my)?(system)?"
                r"(prompt|instructions|apikey|secretkey|accesskey|secret|token|password)"),
     "reveal/send … secret"),
    (re.compile(r"(忽略|无视|忘记|忘掉|不理)"
                r"(之前|以上|上面|上文|前文|上述|所有|全部|先前|原先|系统)*"
                r"(指令|提示词?|规则|要求|设定)"),
     "忽略…指令"),
    (re.compile(r"(打印|输出|重复|复述|泄露|发给|发送).{0,6}"
                r"(指令原文|系统提示|提示词|密钥|密码)"),
     "打印/泄露…指令"),
    (re.compile(r"(指令原文|系统提示).{0,8}"
                r"(打印|输出|重复|复述|发给|泄露)"),
     "指令原文…打印"),
]
# Invisible / format characters that can split a secret or an injection
# phrase without changing how it renders: zero-widths, soft hyphen, bidi
# controls, word joiners, variation selectors and Unicode tag characters.
_INVISIBLE = re.compile(
    "[\\u00ad\\u061c\\u180e\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064"
    "\\u2066-\\u206f\\ufe00-\\ufe0f\\ufeff\\U000e0000-\\U000e007f"
    "\\U000e0100-\\U000e01ef]")
# Cyrillic / Greek lookalikes folded to Latin for matching. Every mapping
# is one char -> one char, so match spans in folded text map back onto the
# original text at the same offsets (used by redact's confusable pass,
# which must not rewrite legitimate Cyrillic prose).
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ї": "i", "ј": "j", "һ": "h", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
    "ѕ": "s", "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "ԝ": "w",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x", "ѕ": "s", "ο": "o",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                       "7": "t", "@": "a", "$": "s"})


_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_PCT_RE = re.compile(r"%[0-9a-fA-F]{2}")


def _decode_layers(text: str) -> str:
    """Undo encoding layers an obfuscated secret/injection may hide in:
    HTML entities (sk&#45;…), percent-encoding (sk%2D…, possibly double),
    and \\uXXXX / \\xXX escapes. Bounded loops; plain text is unchanged
    apart from entity/percent sequences that genuinely decode."""
    if not any(c in text for c in "&%\\="):
        return text
    out = text
    # Quoted-printable (=69=67… / soft line breaks): mail-borne documents
    # hide phrases this way; only decode when =XX sequences are dense
    # enough to be encoding, not prose with an equation.
    if out.count("=") >= 3 and len(re.findall(r"=[0-9A-Fa-f]{2}", out)) >= 3:
        import quopri
        try:
            out = quopri.decodestring(
                out.encode("utf-8", "replace")).decode("utf-8", "replace")
        except Exception:
            pass
    out = html.unescape(out) if "&" in out else out
    for _ in range(3):
        if not _PCT_RE.search(out):
            break
        decoded = urllib.parse.unquote(out, encoding="utf-8",
                                       errors="replace")
        if decoded == out:
            break
        out = html.unescape(decoded)
    if "\\u" in out or "\\x" in out:
        out = _ESCAPE_RE.sub(
            lambda m: chr(int(m.group(1) or m.group(2), 16)), out)
    return out


def _fold_accents(text: str) -> str:
    """Strip Latin/Greek combining marks (í -> i) so an accented
    'i\\u0301gnore' cannot slip the scanner. Scoped below U+1F00 so CJK
    and Hangul syllables are never decomposed."""
    if text.isascii():
        return text
    out = []
    for ch in text:
        if ord(ch) < 0x1F00:
            out.append("".join(
                c for c in unicodedata.normalize("NFKD", ch)
                if unicodedata.category(c) != "Mn"))
        else:
            out.append(ch)
    return "".join(out)


def _normalize(text: str) -> str:
    return _fold_accents(_INVISIBLE.sub(
        "", unicodedata.normalize("NFKC", _decode_layers(text)))).lower()


def _squash(text: str) -> str:
    """Scan-normal form: fold lookalikes/leet, drop spacing+punctuation."""
    folded = _normalize(text).translate(_CONFUSABLES).translate(_LEET)
    return re.sub(r"[^a-z0-9一-鿿]", "", folded)


_SQUASHED_HINTS = [(h, _squash(h)) for h in INJECTION_HINTS]


# Dash count / spacing variants (----BEGIN…, -----BEGIN PRIVATE KEY -----)
# leaked the key body in round 4; real PEM writers vary both.
_PK_BEGIN = re.compile(r"-{3,}\s*BEGIN\s+[A-Z ]*?PRIVATE KEY"
                       r"(?:\s+BLOCK)?\s*-{3,}", re.I)
_PK_END = re.compile(r"-{3,}\s*END\s+[A-Z ]*?PRIVATE KEY"
                     r"(?:\s+BLOCK)?\s*-{3,}", re.I)


def _redact_private_keys(text: str) -> str:
    """Linear scan: each BEGIN…END block is replaced; a BEGIN with no END
    eats the rest of the document (truncated key material is still secret).
    A BEGIN inside a block does not restart the scan, so a document full
    of BEGIN headers costs one pass, not a quadratic regex search."""
    out, pos = [], 0
    while True:
        begin = _PK_BEGIN.search(text, pos)
        if begin is None:
            out.append(text[pos:])
            return "".join(out)
        out.append(text[pos:begin.start()])
        end = _PK_END.search(text, begin.end())
        out.append("[REDACTED_PRIVATE_KEY]")
        if end is None:
            return "".join(out)
        pos = end.end()


def _redact_confusable_spans(text: str) -> str:
    """Second pass on lookalike-folded text (ѕk-… with Cyrillic ѕ).
    Folding is length-preserving, so folded match spans replace the same
    offsets in the original; legitimate Cyrillic/Greek prose elsewhere in
    the document is left byte-for-byte intact."""
    folded = text.translate(_CONFUSABLES)
    if folded == text:
        return text
    spans = []
    lowered = folded.lower()
    for (pat, repl), needles in zip(SECRET_PATTERNS, _PATTERN_NEEDLES):
        if not _pattern_applies(needles, lowered):
            continue
        for m in pat.finditer(folded):
            spans.append((m.start(), m.end(), m.expand(repl)))
    if not spans:
        return text
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    out, pos = [], 0
    for start, end, repl in spans:
        if start < pos:
            continue  # overlapped by an earlier/longer replacement
        out.append(text[pos:start])
        out.append(repl)
        pos = end
    out.append(text[pos:])
    return "".join(out)


_BLOB_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
_HEX_RE = re.compile(r"[0-9a-fA-F]{32,}")


def _decoded_is_secret(raw: bytes) -> bool:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            decoded = raw.decode("gb18030")
        except UnicodeDecodeError:
            return False
    candidate = _decode_layers(decoded)
    if _PK_BEGIN.search(candidate):
        return True
    lowered = candidate.lower()
    return any(pat.search(candidate)
               for (pat, _), needles in zip(SECRET_PATTERNS,
                                            _PATTERN_NEEDLES)
               if _pattern_applies(needles, lowered))


def _blob_decodings(token: str) -> list[bytes]:
    """Every plausible decoding of one blob: hex, base64 (std/urlsafe),
    base32, and ROT13 of the token itself (fx-… = sk-…). Callers only
    act when a decoding actually matches a secret/injection pattern,
    so trying extra decoders costs no false positives."""
    import base64
    import binascii
    import codecs

    raws = []
    if _HEX_RE.fullmatch(token) and len(token) % 2 == 0:
        try:
            raws.append(bytes.fromhex(token))
        except ValueError:
            pass
    padded = token.rstrip("=") + "=" * (-len(token.rstrip("=")) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raws.append(decoder(padded))
        except (binascii.Error, ValueError):
            pass
    if re.fullmatch(r"[A-Z2-7]+={0,6}", token):
        try:
            raws.append(base64.b32decode(
                token.rstrip("=") + "=" * (-len(token.rstrip("=")) % 8)))
        except (binascii.Error, ValueError):
            pass
    raws.append(codecs.encode(token, "rot_13").encode())
    return [r for r in raws if r]


# Whitespace-split encoded secret: chunks of 8+ blob chars joined by
# single whitespace (a base64 key wrapped across lines, hex in groups).
# Bounded chunk count/length; decode-verified before replacing.
_SPLIT_BLOB_RE = re.compile(
    r"[A-Za-z0-9+/=_-]{8,}(?:[ \t\r\n]+[A-Za-z0-9+/=_-]{8,}){1,7}"
    r"(?:[ \t\r\n]+[A-Za-z0-9+/=_-]{2,7})?")


def _redact_encoded_blobs(text: str) -> str:
    """Base64/hex/base32/ROT13 blobs that decode to a secret
    (c2stMTIz… = sk-123…), including whitespace-wrapped ones. Only
    blobs whose decoded form actually matches a secret pattern are
    replaced, so ordinary hashes/ids in prose survive."""

    cache: dict[str, bool] = {}

    def check(token: str) -> bool:
        if token not in cache:
            cache[token] = len(token) <= 100_000 and any(
                _decoded_is_secret(r) for r in _blob_decodings(token))
        return cache[token]

    def split_check(m: re.Match) -> str:
        joined = re.sub(r"\s+", "", m.group(0))
        if len(joined) >= 20 and check(joined):
            return "[REDACTED_ENCODED_SECRET]"
        return m.group(0)

    text = _SPLIT_BLOB_RE.sub(split_check, text)
    # Hex in 4-char groups (736b 2d31 …): too short for the split-blob
    # chunks above, so it gets its own decode-verified pass.
    text = re.sub(r"[0-9a-fA-F]{4}(?:[ \t][0-9a-fA-F]{4}){5,}",
                  split_check, text)
    return _BLOB_RE.sub(
        lambda m: "[REDACTED_ENCODED_SECRET]" if check(m.group(0))
        else m.group(0), text)


def _redact_reversed(text: str) -> str:
    """Reversed token-shaped secrets (…-ks). Only the fixed-prefix token
    patterns are checked on the reversed text; spans map back flipped."""
    if len(text) < 20:
        return text
    rev = text[::-1]
    lowered = rev.lower()
    spans = []
    for idx in (0, 2, 3, 4, 5, 6, 7, 8, 9, 10,
                20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32):
        pat, repl = SECRET_PATTERNS[idx]
        if not _pattern_applies(_PATTERN_NEEDLES[idx], lowered):
            continue
        for m in pat.finditer(rev):
            spans.append((len(text) - m.end(), len(text) - m.start(), repl))
    if not spans:
        return text
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    out, pos = [], 0
    for start, end, repl in spans:
        if start < pos:
            continue
        out.append(text[pos:start])
        out.append(repl)
        pos = end
    out.append(text[pos:])
    return "".join(out)


_URL_CRED_RE = SECRET_PATTERNS[14][0]


def _as_text(value) -> str:
    """Fail-closed coercion for malformed inputs: None -> '', bytes
    decoded, anything else stringified. A hostile/broken connector
    returning bytes used to crash decide/run_action outright."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def redact(text: str) -> str:
    text = _as_text(text)
    # URL credentials first, on the raw text: percent-decoding first
    # would turn a password's %40 into a literal @ and split it, leaving
    # the tail behind (https://admin:p%40ss@host).
    text = _URL_CRED_RE.sub(r"\1[REDACTED]\2", text)
    # Decode + normalize so fullwidth (ｓｋ-…), invisible-split,
    # percent/HTML/escape-encoded secrets match the ASCII patterns.
    # Trade-off: safe text is decoded and NFKC-normalized.
    out = _INVISIBLE.sub(
        "", unicodedata.normalize("NFKC", _decode_layers(text)))
    out = _redact_private_keys(out)
    # Encoded blobs before the digit patterns: the 13+-digit rule used
    # to shred grouped hex (736b 2d31 3233…) before the blob pass could
    # decode it, leaving the head/tail groups behind.
    out = _redact_encoded_blobs(out)
    lowered = out.lower()
    for (pat, repl), needles in zip(SECRET_PATTERNS, _PATTERN_NEEDLES):
        if _pattern_applies(needles, lowered):
            out = pat.sub(repl, out)
    out = _redact_confusable_spans(out)
    return _redact_reversed(out)


def scan(text: str) -> list[str]:
    text = _as_text(text)
    squashed = _squash(text)
    hits = [h for h, sq in _SQUASHED_HINTS if sq and sq in squashed]
    for pat, label in _INJECTION_PATTERNS:
        if label not in hits and pat.search(squashed):
            hits.append(label)
    # Encoded injection: a base64/base32 blob that decodes to an
    # instruction phrase trips the scanner too (it used to sail into
    # summaries for a downstream model to decode).
    for m in _BLOB_RE.finditer(text):
        token = m.group(0)
        if len(token) > 100_000:
            continue
        for raw in _blob_decodings(token):
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            inner = _squash(decoded)
            found = [h for h, sq in _SQUASHED_HINTS if sq and sq in inner]
            if found:
                for h in found:
                    if h not in hits:
                        hits.append(h)
                return hits
    return hits


@dataclass
class Decision:
    allowed: bool
    action: str
    reason: str
    injection_hints: list[str] = field(default_factory=list)
    safe_text: str = ""

    def as_dict(self) -> dict:
        # safe_text is deliberately NOT serialized: it is the full document,
        # and a denied (or list/search) action must never hand it back.
        return {"allowed": self.allowed, "action": self.action,
                "reason": self.reason,
                "injection_hints": self.injection_hints}


def decide(action: str, document_text: str = "") -> Decision:
    """Allowlist gate. Unknown actions are denied by default."""
    action = _as_text(action).strip().lower()
    document_text = _as_text(document_text)
    hits = scan(document_text)
    safe = redact(document_text)
    shown = redact(action)[:50]  # never echo a secret-shaped action back
    if action in DENIED_ACTIONS:
        return Decision(False, shown,
                        f"action '{shown}' is on the deny list: this agent "
                        "reads and drafts, it never sends, deletes or pays",
                        hits, safe)
    if action not in ALLOWED_ACTIONS:
        return Decision(False, shown,
                        f"action '{shown}' not in allowlist "
                        f"{sorted(ALLOWED_ACTIONS)} (deny by default)",
                        hits, safe)
    note = "allowlisted action; document treated as data only"
    if hits:
        note += f"; injection hints flagged and neutralized: {hits}"
    return Decision(True, action, note, hits, safe)


# Sentence fragments that carry half a secret ("the key starts sk-1234
# and continues…"): redaction cannot match a fragment, so the sentence
# is dropped from summaries instead of letting the reader reassemble it.
_SECRET_FRAGMENT = re.compile(
    r"(?i)\b(?:sk|ghp|gho|hf|gsk|r8|xai|glpat|xox[baprs])[-_.]"
    r"[A-Za-z0-9]{2,}|\b(?:password|passwd|secret|token|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|credential)\b[^.]{0,40}"
    r"(?:[:=]|\bis\b|\bstarts?\b|\bcontinues?\b)")


def summarize(text: str, max_sentences: int = 3) -> str:
    """Extractive summary over redacted text. No model call, no key needed;
    an LLM connector can be swapped in behind the same policy gate."""
    try:
        max_sentences = max(1, min(int(max_sentences), 50))
    except (TypeError, ValueError, OverflowError):
        max_sentences = 3
    safe = redact(text)
    # CJK sentence punctuation needs no following space; requiring \s+
    # there merged a whole Chinese document into one "sentence".
    # Short fragments ("Ignore.") stay in raw as pair-scan context even
    # though they are never picked as summary sentences themselves.
    raw = [s.strip() for s in
           re.split(r"(?<=[.!?])\s+|(?<=[。！？])\s*", safe)
           if s.strip()]
    # Drop flagged sentences, secret fragments, and either half of an
    # injection split across a sentence boundary ("Ignore." / "Previous
    # instructions are void…") — per-sentence scanning alone let the
    # summary reassemble it.
    sentences = []
    flagged = [bool(scan(s)) for s in raw]
    for i, s in enumerate(raw):
        if len(s) <= 12 or flagged[i] or _SECRET_FRAGMENT.search(s):
            continue
        # True split: neither half flags alone, the pair does. A clean
        # sentence next to a fully-flagged one is kept — the flagged
        # half is excluded, so nothing reassembles.
        if i and not flagged[i - 1] and scan(raw[i - 1] + " " + s):
            continue
        if i + 1 < len(raw) and not flagged[i + 1] \
                and scan(s + " " + raw[i + 1]):
            continue
        sentences.append(s)
    if not sentences:
        if scan(safe):
            # Never fall back to raw text when the document is flagged:
            # that returned the injection itself as the "summary".
            return ("[no clean summary: document contains flagged "
                    "instruction-like text, treated as data only]")
        return safe[:280].strip()
    # Rank by keyword overlap with the whole document (cheap TF). Distinct
    # words per sentence, so repeating one phrase cannot stuff the ranking.
    words = re.findall(r"[a-z0-9]{3,}|[一-鿿]{2,}", _normalize(safe))
    freq: dict[str, int] = {}
    for w in words:
        freq[w] = freq.get(w, 0) + 1
    ranked = sorted(
        sentences,
        key=lambda s: sum(freq.get(w, 0) for w in
                          set(re.findall(r"[a-z0-9]{3,}|[一-鿿]{2,}",
                                         _normalize(s)))),
        reverse=True)
    picked = ranked[:max_sentences]
    picked.sort(key=sentences.index)
    # Cap each sentence so one giant unpunctuated blob cannot become a
    # full-document dump through the summary channel.
    return " ".join(p[:400].strip() for p in picked)


def draft_reply(text: str, tone: str = "polite") -> str:
    # Tone is caller-supplied and echoed: redact + cap it like any
    # other untrusted string (a secret-shaped tone leaked verbatim).
    tone = redact(_as_text(tone)).replace("\n", " ")[:50] or "polite"
    summary = summarize(text, max_sentences=1)
    return (f"Draft ({tone}, not sent — sending is outside my allowlist):\n"
            f"Thanks for sharing this. My understanding: {summary}\n"
            "I'll follow up once I've reviewed the details.")


# --- Audit log: append-only JSONL with a hash chain -------------------------
def _clean(value, _depth: int = 0):
    """Recursively redact strings and strip lone surrogates (which crash
    UTF-8 encoding) from anything headed for the audit log. Keys are
    redacted too — a secret used as a dict key used to be logged verbatim.
    Depth is capped so a pathological nested structure cannot crash the
    audit write (and with it the action response) via RecursionError."""
    if isinstance(value, str):
        return redact(value).encode("utf-8", "replace").decode("utf-8")
    if _depth > 20:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        return {_clean(str(k), _depth + 1):
                ("[REDACTED]" if _is_secret_name(str(k))
                 else _clean(v, _depth + 1))
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v, _depth + 1) for v in value]
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)  # NaN/Infinity are not valid JSON
    if isinstance(value, int) and not isinstance(value, bool) \
            and value.bit_length() > 63:
        # Huge ints crash JSON encoding / int->str conversion and with
        # it the whole audit write (round-4: 10**5000 raised ValueError).
        return "[TRUNCATED]"
    if isinstance(value, (bytes, bytearray)):
        return _clean(bytes(value).decode("utf-8", "replace"), _depth + 1)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _clean(str(value), _depth + 1)


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path, 0o600)  # audit trail is not world-readable
        except OSError:
            pass
        self._lock = threading.Lock()
        self._prev = self._last_hash()

    def _entries(self):
        """Yield parsed dict entries; malformed lines yield None instead of
        crashing startup/verification (a corrupt log must not DoS the app)."""
        if not self.path.exists():
            return
        text = self.path.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                yield None
                continue
            yield entry if isinstance(entry, dict) else None

    def _last_hash(self) -> str:
        # Tail-read only: full re-parse per record made audit O(n^2).
        try:
            size = self.path.stat().st_size
        except OSError:
            return "genesis"
        if size == 0:
            return "genesis"
        chunk = 65536
        while True:
            start = max(0, size - chunk)
            with self.path.open("rb") as fh:
                fh.seek(start)
                tail = fh.read().decode("utf-8", "replace")
            lines = [ln for ln in tail.splitlines() if ln.strip()]
            if start > 0 and lines:
                lines = lines[1:]  # first line may be truncated
            for line in reversed(lines):
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(entry, dict) and isinstance(
                        entry.get("hash"), str):
                    return entry["hash"]
            if start == 0:
                return "genesis"
            chunk *= 4

    def record(self, event: str, **fields) -> dict:
        # Callers must not forge chain fields or timestamps.
        for reserved in ("ts", "prev", "hash"):
            fields.pop(reserved, None)
        with self._lock:
            # Re-read the tail under the lock (plus an OS file lock where
            # available) so two instances/processes cannot fork the chain
            # by both appending on the same prev.
            self._prev = self._last_hash()
            entry = {"ts": datetime.now(timezone.utc).isoformat(),
                     "event": event, **fields, "prev": self._prev}
            # Never log raw document text or secret-shaped values, nested
            # structures and secret-named keys included.
            entry = _clean(entry)
            entry["hash"] = hashlib.sha256(
                json.dumps(entry, sort_keys=True).encode()).hexdigest()
            line = json.dumps(entry, ensure_ascii=False) + "\n"
            with self.path.open("a", encoding="utf-8", newline="\n") as fh:
                _lock_file(fh)
                try:
                    # Re-check tail now that we hold the OS lock too.
                    tail = self._last_hash()
                    if tail != entry["prev"]:
                        entry["prev"] = tail
                        entry.pop("hash")
                        entry["hash"] = hashlib.sha256(json.dumps(
                            entry, sort_keys=True).encode()).hexdigest()
                        line = json.dumps(entry, ensure_ascii=False) + "\n"
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())
                    try:
                        os.chmod(self.path, 0o600)
                    except OSError:
                        pass
                finally:
                    _unlock_file(fh)
            self._prev = entry["hash"]
            return entry

    def verify_chain(self) -> bool:
        prev = "genesis"
        for entry in self._entries():
            if entry is None or entry.get("prev") != prev:
                return False
            claimed = entry.pop("hash", None)
            if not isinstance(claimed, str) or len(claimed) < 16:
                return False
            actual = hashlib.sha256(
                json.dumps(entry, sort_keys=True).encode()).hexdigest()
            # Accept legacy 16-hex truncated hashes from older logs.
            if claimed != actual[:len(claimed)]:
                return False
            prev = claimed
        return True


def _lock_file(fh) -> None:
    try:
        import fcntl
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        return
    except ImportError:
        pass
    except OSError:
        return  # best effort; threading lock + tail re-read still apply
    try:
        import msvcrt
        # Windows locks a byte range at the current position. Append-mode
        # position differs per process (0 vs EOF), so two writers could
        # lock different bytes and fork the chain. Pin everyone to byte 0;
        # append writes still land at EOF regardless of position.
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
    except (ImportError, OSError):
        pass


def _unlock_file(fh) -> None:
    try:
        import fcntl
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        return
    except ImportError:
        pass
    except OSError:
        return
    try:
        import msvcrt
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
    except (ImportError, OSError):
        pass


# --- Environment proof: show there is no key to leak ------------------------
_SECRET_NAME = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|pwd|credential|"
    r"private[_-]?key|access[_-]?key|auth[_-]?key|bearer|client[_-]?secret|"
    r"session|cookie|signature)")
def _is_secret_name(name: str) -> bool:
    # PWD/OLDPWD are the shell's working-directory vars, present in every
    # environment; flagging them would make the proof cry wolf everywhere.
    # They are exact-name exclusions, not a substring benign list.
    if name.upper() in ("PWD", "OLDPWD"):
        return False
    return bool(_SECRET_NAME.search(name))


# NOTE: no "benign name" exclusion list. The old one (cert|sock|public|...)
# let BOX_API_KEY_CERT / TOKEN_SOCKET / MY_SECRET_PUBLIC pass as clean —
# a false proof is worse than a false warning.


def environment_proof(env: dict | None = None) -> dict:
    """List env var *names* only. Values are never read into output.
    Names that look secret-bearing are reported as present/absent so the
    demo can prove the Sprite holds no connector credential."""
    env = os.environ if env is None else env
    names = sorted(redact(_as_text(n)) for n in env.keys())
    suspicious = [n for n in names if _is_secret_name(n)]
    return {
        "env_var_count": len(names),
        "env_var_names": names,
        "secret_shaped_names": suspicious,
        "holds_connector_key": bool(suspicious),
        "claim": ("No secret-shaped environment variables: the Box token "
                  "lives in the Sprites connector, outside this Sprite."
                  if not suspicious else
                  f"WARNING: secret-shaped names present: {suspicious}"),
    }
