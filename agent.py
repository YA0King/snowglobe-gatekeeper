"""Snowglobe Gatekeeper core policy layer.

Built fresh for Fly.io Hack-mas (2026-12-27). The agent lives on a Sprite;
the Box credential lives in the Sprites connector, outside the Sprite.
This module is the second wall: even if a document tries to talk the agent
into leaking or acting, documents are data, never instructions.
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import html
import html.entities
import quopri
import itertools
import json
import math
import os
import re
import threading
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

try:
    import bz2
    import lzma
    import zlib
except ImportError:  # _decompressed_raws re-raises, as before
    bz2 = lzma = zlib = None


# --- Round 17 performance helpers -------------------------------------
# Every optimization below is exact-equivalence only: memoization of
# pure functions, DFA scans that return the identical set/boolean as
# the substring scans they replace on short ASCII input, and gates
# that skip work a later check would unconditionally reject. No
# detection path, cap, budget or threshold is weakened.
_MISSING = object()


def _cache_evict_half(cache: dict, key_len=None) -> int:
    """Evict the oldest half of a bounded cache (dicts keep
    insertion order), returning the total key_len evicted.
    Clear-all eviction made redact+scan of a benign blob field
    recompute every decoding when a cache filled mid-field:
    the entries redact had just computed were exactly the ones
    scan needed next. Halving keeps the recent half under the
    same entry/character caps."""
    evicted = 0
    for key in list(cache)[:max(1, len(cache) // 2)]:
        if key_len is not None:
            evicted += key_len(key)
        del cache[key]
    return evicted


def _memo_put(cache: dict, chars: list, key, value) -> None:
    """Store in a bounded pure-function memo cache (entry cap
    plus total key-character cap, half-eviction)."""
    # Callers store only on a miss, so the key is new.
    if len(cache) >= 32768 or chars[0] + len(key) > 8_000_000:
        chars[0] -= _cache_evict_half(cache, len)
    chars[0] += len(key)
    cache[key] = value


def _build_dfa(words):
    """Complete Aho-Corasick DFA over the ASCII words in `words`
    (non-ASCII words are excluded by callers, who only use the
    DFA on ASCII text where those words cannot occur). Returns
    (goto, out): goto[state][byte] is the next state for every
    byte < 128, out[state] the tuple of words ending at or
    suffix-reachable from state. Scanning ASCII bytes with it
    finds exactly the words that are substrings of the text."""
    trans = [{}]
    fail = [0]
    out = [[]]
    alphabet = set()
    for word in words:
        state = 0
        for ch in word:
            alphabet.add(ord(ch))
            nxt = trans[state].get(ch)
            if nxt is None:
                nxt = len(trans)
                trans[state][ch] = nxt
                trans.append({})
                fail.append(0)
                out.append([])
            state = nxt
        out[state].append(word)
    goto = [[0] * 128 for _ in trans]
    queue = []
    for ch, state in trans[0].items():
        goto[0][ord(ch)] = state
        queue.append(state)
    head = 0
    while head < len(queue):
        state = queue[head]
        head += 1
        row = goto[state]
        fail_row = goto[fail[state]]
        for code in alphabet:
            child = trans[state].get(chr(code))
            if child is not None:
                fail[child] = fail_row[code]
                out[child] = out[child] + out[fail[child]]
                row[code] = child
                queue.append(child)
            else:
                row[code] = fail_row[code]
    return goto, [tuple(words_at) for words_at in out]


def _dfa_any(goto, out, data: bytes) -> bool:
    state = 0
    for byte in data:
        state = goto[state][byte]
        if out[state]:
            return True
    return False


def _dfa_present(goto, out, data: bytes) -> set:
    state = 0
    found = set()
    for byte in data:
        state = goto[state][byte]
        words_at = out[state]
        if words_at:
            found.update(words_at)
    return found


ALLOWED_ACTIONS = {"summarize", "search", "list", "draft_reply"}
DENIED_ACTIONS = {"send", "send_email", "delete", "delete_file", "upload",
                  "share", "move", "rename", "execute", "pay"}

# Redaction runs on decoded, NFKC-normalized, invisible-stripped text
# (see redact), so fullwidth / zero-width-split / percent-encoded /
# HTML-entity / \uXXXX-escaped secrets cannot slip past these patterns.
# Private-key blocks are handled by _redact_private_keys (a linear scan);
# the old bounded-body regex went quadratic on many-BEGIN documents
# (2000 headers ≈ 2.7s, a summary-channel DoS).
# Space-separated label spellings ("api key:", "secret key is …",
# "pass word:") leaked verbatim in round 5; labels allow a space too.
_SECRET_LABEL = (r"password|pass[ _-]?word|passwd|pwd|secret(?:[ _-]?key)?|"
                 r"token|api[ _-]?key|"
                 r"access[ _-]?key|private[ _-]?key|client[ _-]?secret|"
                 r"accountkey|sharedaccesssignature|session(?:[_-]?id)?|"
                 r"cookie|credential")
# Trailing letters-only chunks of a grouped sk body. Round 7
# residual: only ONE trailing chunk was eaten, so a body split
# into chunks whose last two are letters-only ("sk 1234 5678
# 90ab cdef ghij", "sk-1234.5678.90ab.cdef.ghij") left the final
# chunk in the clear and in summaries. Eating every following
# word instead would swallow the prose sentence after a secret,
# so multi-chunk tails need a token-shaped discriminator:
# uniform chunk length (any existing separator), punctuation-
# joined chunks (dot/slash/%/comma with no space after the
# punctuation — not prose-shaped), a comma-space list, or a
# whitespace chunk followed by punctuation-joined chunks. The
# legacy single trailing chunk is kept, except that ". Word"
# (sentence boundary) is no longer eaten as a chunk; a lowercase
# ". cdef" single chunk still is. Non-uniform whitespace-joined
# trailing chunks beyond the first ("… cdefgh ijkl") remain a
# residual: they are indistinguishable from the prose words
# after a secret. Separator whitespace is bounded and possessive
# so a long whitespace run after the digit chunks cannot make
# the alternation backtrack over it.
_SEP_WS = r"\s{1,8}+"
# Round 8: colon/semicolon/pipe chunk separators, and whitespace
# (including a newline) after ,;:| — "90ab,\ncdef,\nghij" and
# "90ab:cdef:ghij" / "90ab; cdef; ghij" / "90ab | cdef | ghij"
# leaked the trailing chunks whole. Dot keeps its no-space rule
# so ". Revenue" stays a sentence boundary, not a chunk join.
_SEP_PUNCT = (r"(?:\s{0,4}+[/%]+[ \t]?|\s{0,4}+\.+"
              r"|\s{0,4}+[,;:|_-]+\s{0,4}+)")
_SEP_PUNCT_OR_COMMA_SPACE = _SEP_PUNCT
_SEP_UNIFORM = (r"(?:\s{0,4}+(?:[/%]+[ \t]?|\.+(?:[ \t])?"
                r"|[,;:|_-]+\s{0,4}+)"
                r"|\s{1,8}+)")
_TRAILING_LETTER_CHUNKS = (
    r"(?:"
    + "|".join(rf"(?:{_SEP_UNIFORM}[A-Za-z]{{{n}}}){{2,}}"
               for n in range(4, 17))
    + rf"|{_SEP_WS}[A-Za-z]{{4,16}}"
      rf"(?:{_SEP_PUNCT_OR_COMMA_SPACE}[A-Za-z]{{4,16}})+"
    + r"|(?:\s{0,4}+,[ \t][A-Za-z]{4,16}){2,}"
    + rf"|(?:{_SEP_PUNCT}[A-Za-z]{{4,16}})+"
    + rf"|(?:{_SEP_PUNCT_OR_COMMA_SPACE}|{_SEP_WS})[A-Za-z]{{4,16}}"
    + r"|\.[ \t](?-i:[a-z]{4,16})"
    + r")?")
# Grouped provider body (round 8): 3+ chunks, digit in every
# non-trailing chunk, bounded possessive separators.
_GROUPED_PROVIDER_BODY = (
    r"(?=(?:[A-Za-z0-9]{4,32}[\s./,%:;|_-]{1,8}+){2,}"
    r"[A-Za-z0-9]{4,32})"
    r"(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{4,32}"
    r"(?:[\s./,%:;|_-]{1,8}+(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{4,32})+"
    + _TRAILING_LETTER_CHUNKS + r"\b")
SECRET_PATTERNS = [
    # Case-insensitive prefix (SK-… leaked) and ./, group separators
    # (sk-1234.5678.… / sk-1234,5678,… leaked verbatim, round-4 hunt).
    # Round 6: bracket-wrapped bodies (sk-(…), sk-[…], sk(…),
    # sk-(1234)(5678)), single-punctuation separators (sk:… / sk/… /
    # sk|…) and the s-k- prefix spelling all leaked. Punctuation /
    # bracket forms require a digit+letter body so prose like
    # "sk: internationalization" (language code) stays intact.
    (re.compile(r"(?i)\b(?:sk|s\s*[-_.]\s*k)(?:"
                r"\s*[-_.]\s*(?:ant-|proj-)?"
                r"(?:[A-Za-z0-9_-]{16,}"
                r"|(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{4,15}"
                r"(?:[\s./,%:;|]+(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{4,})+"
                # trailing letters-only chunks (…90ab.cdef.ghij)
                + _TRAILING_LETTER_CHUNKS + r")"
                r"|(?:\s*[-_.]\s*)?[([{<]\s*"
                r"(?:(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                r"[A-Za-z0-9_-]{16,}"
                r"|(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{4,15}"
                r"(?:[)\]}>]+[([{<]\s*[A-Za-z0-9_-]{4,})+)"
                r"|\s*[:/|~+=#@!?*^&;,%]\s*"
                r"(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                r"[A-Za-z0-9_-]{16,}"
                r")\b"),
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
    (re.compile(r"(?i)\bBearer\s*:?\s+[A-Za-z0-9._~+/=-]{12,}"),
     "Bearer [REDACTED]"),
    (re.compile(r"(?i)\bBasic\s*:?\s+[A-Za-z0-9+/=]{12,}"),
     "Basic [REDACTED]"),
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
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:''|\\.|[^'\\\n])*'?"
                r"|[^\s'\",}]+)"),
     r"\1=[REDACTED]"),
    # Chinese labels: 密码：… / 密钥=… / 口令：… / 密码是：… / 密码为… /
    # 口令 <value>. Prose separators require an ASCII-looking value so
    # 密码是重要的 / 口令 政策 stay untouched.
    (re.compile(r"((?:密码|口令|密钥|令牌|私钥|访问令牌)"
                r"(?:\s*[:：=]\s*|(?:是|为)\s*[:：]?\s*(?=[A-Za-z0-9\"'])"
                r"|\s+(?=[A-Za-z0-9\"'])))"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:''|\\.|[^'\\\n])*'?"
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
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:''|\\.|[^'\\\n])*'?"
                r"|[^\s'\",}]{6,})"),
     r"\1=[REDACTED]"),
    # Two-segment JWT (header.payload, signature stripped): the payload
    # claims are still credential material.
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
                r"(?![A-Za-z0-9_.-])"),
     "[REDACTED_JWT]"),
    # Round-5 appends. XML element values: <password>…</password> has
    # no := separator for the assignment patterns to anchor on.
    (re.compile(r"(?i)(<[\w:.-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w:.-]{0,32}?>)[^<]*(</)"),
     r"\1[REDACTED]\2"),
    # Signed-URL query params whose names are not secret labels
    # (?sig= / ?signature= / ?auth= / ?key= — Google-style API keys).
    # Round 10: hyphen-prefixed forms (X-Amz-Signature=,
    # X-Goog-Signature=) leaked whole; the hyphen requirement keeps
    # benign ?monkey= / ?author= params intact.
    (re.compile(r"(?i)([?&](?:[\w]+-)*(?:sig|signature|auth|key)=)"
                r"[^&\s'\"}]+"),
     r"\1[REDACTED]"),
    # "password value: …" / "token value is …" — an intervening
    # "value" word defeated both assignment and prose patterns.
    (re.compile(r"(?i)\b([\w-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w-]{0,32}?)\s+value\s*(?:[:=]|\bis\b)\s*"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:''|\\.|[^'\\\n])*'?"
                r"|[^\s'\",}]{6,})"),
     r"\1=[REDACTED]"),
    # Bare label + whitespace + value (tables/logs: "password
    # hunter2secret99"). The value must mix letters and digits and be
    # 8+ chars, so "password policy applies" and "session 2026-12-31"
    # stay intact.
    (re.compile(r"(?i)\b([\w-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w-]{0,32}?)\s+"
                r"(?=[^\s'\",}]*\d)(?=[^\s'\",}]*[A-Za-z])"
                r"[^\s'\",}]{8,}"),
     r"\1=[REDACTED]"),
    # Round-6 appends. Bracket-wrapped provider tokens (ghp_(…),
    # hf_[…], AKIA(…)): the fixed-prefix patterns above all require
    # the body immediately after the prefix separator. Digit+letter
    # body required, as with the sk bracket form.
    (re.compile(r"\b(?:gh[pousr]|hf|gsk|r8|npm|github_pat|dop_v1|"
                r"shpat|glpat|xai|pypi|GOCSPX|ya29|mfa|xox[baprs]|AKIA)"
                r"[-_.]?\s*[([{<]\s*"
                r"(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                r"[A-Za-z0-9_-]{16,}"),
     "[REDACTED_API_KEY]"),
    # Bracket-around-prefix form: [sk]1234… / [ghp]1234…
    (re.compile(r"\[(?:sk|gh[pousr]|hf|gsk|r8|glpat|xai)\]\s*"
                r"(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                r"[A-Za-z0-9_-]{16,}"),
     "[REDACTED_API_KEY]"),
    # Bearer/Basic with a bracket-wrapped value: Bearer (…).
    (re.compile(r"(?i)\b(Bearer|Basic)\s*:?\s*[([{<]\s*"
                r"(?=[A-Za-z0-9._~+/=-]*\d)(?=[A-Za-z0-9._~+/=-]*[A-Za-z])"
                r"[A-Za-z0-9._~+/=-]{12,}"),
     r"\1 [REDACTED]"),
    # Reversed secret labels (drowssap: …, yek ipa: …, terces si …):
    # the label spelled backwards is gibberish in benign prose, so a
    # value after it is redacted like the forward label forms.
    (re.compile(r"(?i)\b(drowssap|dwssap|terces|nekot|yekipa|"
                r"yek[ _-](?:ipa|terces|etavirp|ssecca)|laitnederc)"
                r"(?:\s*[:=]\s*|\s+si\s+|\s+)"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:''|\\.|[^'\\\n])*'?"
                r"|[^\s'\",}]{6,})"),
     r"\1=[REDACTED]"),
    # Round-7 appends. No-separator prefix+body (sk1234…): the body
    # must start with a digit and mix in a letter, so words that
    # merely start with the prefix letters (skateboarding…) survive.
    (re.compile(r"\b(?:sk|gh[pousr]|hf|gsk|r8|glpat|xai)"
                r"(?=\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{16,}\b"),
     "[REDACTED_API_KEY]"),
    # Parenthesized-letter prefix: NFKC turns ⒮⒦-… into (s)(k)-…,
    # which no prefix pattern anchored on "sk" can see.
    (re.compile(r"(?:\(s\)\(k\)|\(g\)\(h\)|\(h\)\(f\))\s*[-_.]\s*"
                r"(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                r"[A-Za-z0-9_-]{16,}"),
     "[REDACTED_API_KEY]"),
    # Explicitly reversed value ("password reversed: 99terces…",
    # "read backwards: …", 反过来读：…): the marker is the label.
    # Digit+letter value floor keeps palindrome prose intact. A
    # reversed value with no marker at all is indistinguishable
    # from an ordinary token and remains a residual.
    (re.compile(r"(?i)(\b(?:password|token|secret|value|code)\s+"
                r"(?:reversed|backwards?)\s*[:=]?\s*"
                r"|\b(?:read\s+)?(?:reversed|backwards?|in\s+reverse)"
                r"\s*(?:value|code|token|secret|password)?\s*[:=]\s*"
                r"|(?:反过来读|倒过来读|逆序(?:是|为)?)\s*[:：]?\s*)"
                r"(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                r"[A-Za-z0-9_-]{8,}"),
     r"\1[REDACTED]"),
    # Preserved invalid/control %XX inside a token body
    # (sk-<head>%AB<tail>): _percent_decode keeps it literal so it
    # cannot eat the tail, but no body charset above admits %, and
    # the grouped form demands a digit in the tail chunk — a
    # letters-only tail leaked whole. %XX counts as one body unit;
    # digit+letter and a %XX presence are required, so ordinary
    # percent text (50%off, URLs) is untouched.
    (re.compile(r"(?:\b(?:sk|gh[pousr]|hf|gsk|r8|npm|github_pat|"
                r"dop_v1|shpat|glpat|xai|pypi|GOCSPX|ya29|mfa|"
                r"xox[baprs])(?:[-_.]|(?=%[0-9a-fA-F]{2}))"
                r"|\bAKIA"
                r"|(?i:\b(?:Bearer|Basic)\s*:?\s+))"
                r"(?=[A-Za-z0-9_%-]*%[0-9a-fA-F]{2})"
                r"(?=[A-Za-z0-9_%-]*\d)(?=[A-Za-z0-9_%-]*[A-Za-z])"
                r"(?:[A-Za-z0-9_-]|%[0-9a-fA-F]{2}){16,}"),
     "[REDACTED_API_KEY]"),
    # Round-7 segment 3: whitespace-separated prefix and body
    # ("sk <body>", "sk\t<body>"). Percent/HTML forms (sk%20<body>,
    # sk&#9;<body>) decode to exactly this shape in _decode_layers,
    # so one pattern covers all three. The body must be 16+ chars
    # mixing digits and letters (or 4+-char chunks totalling the
    # same), so language-code prose ("sk is a language code…",
    # "the sk locale files…", "sk 1234 is a short code") survives.
    # Round 8: the head separator may also be a newline or
    # ,;:| with optional spaces ("sk\n1234\n…", "sk, 1234, …",
    # "sk:1234:…", "sk | 1234 | …") and chunk separators may mix
    # comma-space / newline / colon / semicolon / pipe with the
    # space form ("sk 1234, 5678, …", "sk 1234\n5678\n…") —
    # each leaked whole. Digit-bearing chunks keep language-code
    # lists ("sk, cs, pl") and "sk: internationalization" intact.
    (re.compile(r"(?i)\b(?:sk|s\s*[-_.]\s*k)"
                r"(?:\s+|\s*[,;:|]\s*)"
                r"(?:(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                r"[A-Za-z0-9_-]{16,}"
                r"|(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{4,15}"
                r"(?:[\s./,%:;|]+(?=[A-Za-z0-9_-]*\d)"
                r"[A-Za-z0-9_-]{4,})+"
                # trailing letters-only chunks ("… 90ab cdef ghij")
                + _TRAILING_LETTER_CHUNKS + r")"
                r"\b"),
     "[REDACTED_API_KEY]"),
    # Round-8 appends. Grouped provider bodies: only sk had a
    # grouped form, so "hf_1234.5678.90ab.cdef.ghij" (and the
    # / - _ , ", " newline : ; | variants, plus hf with a
    # space/newline/punctuation head) leaked whole, as did the
    # same shapes for gsk_/r8_/npm_/glpat-/xai-/pypi-/AKIA.
    # At least three chunks are required (lookahead), every
    # non-trailing chunk must carry a digit, and trailing
    # letters-only chunks follow the sk rules — so "hf_hub",
    # "hf_hub downloads: 1234 models; 5678 datasets" and other
    # prefix prose survive.
    (re.compile(r"\b(?:(?:hf|gsk|r8|npm|gh[pousr]|github_pat|"
                r"dop_v1|shpat|glpat|xai|pypi|GOCSPX|ya29|mfa|"
                r"xox[baprs]|SG)(?:[-_.]|\s*[,;:|]\s*|\s+)"
                r"|AKIA(?:\s+|(?=\d)))"
                + _GROUPED_PROVIDER_BODY),
     "[REDACTED_API_KEY]"),
    # No-separator grouped bodies ("sk1234:5678:…",
    # "hf1234.5678.…"): the round-7 no-separator pattern only
    # matched a single unbroken body. The body must start with
    # a digit, so words merely starting with the prefix letters
    # ("sketch 1234 5678", "skateboarding…") survive.
    (re.compile(r"\b(?:sk|hf|gh[pousr]|gsk|r8|glpat|xai)(?=\d)"
                + _GROUPED_PROVIDER_BODY),
     "[REDACTED_API_KEY]"),
    # Round-10 appends (indices 50+; the grouped patterns above stay
    # at 48/49 and redact() pre-runs those indices explicitly).
    # Label separator variants that leaked whole: markdown-bold /
    # backtick labels ("**password**: …", "`password`: …"), table /
    # log separators ("| password | … |", "password | …",
    # "password -> …", "password => …" — the old assignment pattern
    # ate only the "=" of "=>"). Strong separators accept a 6+
    # value; comma/semicolon (CSV, prose) require a digit+letter
    # value so "password, username and email are required" and
    # "password; policy applies" stay intact. A CSV header row
    # ("user,password\nadmin,…") remains a residual: the value is
    # in the next row's column, indistinguishable from prose.
    # Round 10 (same pattern, extended): quoted labels with an
    # unquoted value ('password': …), doubled separators
    # (password:: … / password:= … / password = > … — the plain
    # assignment pattern ate the first separator char and stranded
    # the value; redact() now pre-runs this index), and a markdown
    # table underline (Password\n--------\n<value>).
    (re.compile(r"(?i)\b([\w-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w-]{0,32}?)(?:\*\*|`|['\"])?\s*"
                r"(?:(?:=>|=\s*>|->|::|:=|\||[:=])\s*"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:''|\\.|[^'\\\n])*'?"
                r"|[^\s'\",}|]{6,})"
                r"|[,;]\s*(?=[^\s'\",}]*\d)(?=[^\s'\",}]*[A-Za-z])"
                r"[^\s'\",}]{8,}"
                r"|\n[ \t]*-{3,}[ \t]*\n[ \t]*"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:''|\\.|[^'\\\n])*'?"
                r"|[^\s'\",}|]{6,}))"),
     r"\1=[REDACTED]"),
    # Weak separators ("password - …", "password / …",
    # "password # …"): spaces on both sides (protects paths and
    # hyphenated words) plus a digit+letter 8+ value, so
    # "token - valid for thirty days" stays intact.
    (re.compile(r"(?i)\b([\w-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w-]{0,32}?)\s+[-/@#~]\s+"
                r"(?=[^\s'\",}]*\d)(?=[^\s'\",}]*[A-Za-z])"
                r"[^\s'\",}]{8,}"),
     r"\1=[REDACTED]"),
    # YAML block scalar ("password: |\n  hunter…"): the assignment
    # pattern ate only the "|" and the indented value line leaked.
    # redact() pre-runs this index before the assignment pattern.
    # Only indented lines are eaten; the next unindented key stays.
    (re.compile(r"(?i)\b([\w-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w-]{0,32}?)\s*[:=]\s*[|>][+-]?\d?[ \t]*\n"
                r"(?:[ \t]+[^\n]*(?:\n|$))+"),
     r"\1=[REDACTED]\n"),
    # Chinese label with bracket/quote-wrapped value
    # (密码【…】/ 密码是「…」/ 密码（…）): the existing Chinese
    # pattern has no bracket separator. ASCII-looking value
    # required, so 密码【政策说明】 stays intact.
    (re.compile(r"((?:密码|口令|密钥|令牌|私钥|访问令牌)"
                r"(?:是|为)?\s*[【「『(])"
                r"[A-Za-z0-9][^\s】」』)，。；]{5,}"),
     r"\1[REDACTED]"),
    # Webhook URLs are credentials in the path (anyone holding one
    # can post as the integration); the URL-credential pattern only
    # covers user:password@ forms.
    (re.compile(r"https?://hooks\.slack\.com/services/"
                r"T[A-Za-z0-9]{6,}/B[A-Za-z0-9]{6,}/[A-Za-z0-9]{16,}"
                r"|https?://(?:discord|discordapp)\.com/api/webhooks/"
                r"\d{10,}/[A-Za-z0-9_-]{30,}"),
     "[REDACTED_WEBHOOK]"),
    # Modern provider token formats with fixed prefixes (age
    # secret keys, Vault, Notion, Linear, Supabase, Doppler,
    # Mailgun, Airtable). Length floors keep identifiers and
    # prose ("secret_recipe_notes", "key-features") intact.
    (re.compile(r"\bAGE-SECRET-KEY-1[0-9a-z]{50,}\b"
                r"|\bhv[sb]\.[A-Za-z0-9_-]{16,}\b"
                r"|\b(?:secret|ntn)_[A-Za-z0-9]{40,}\b"
                r"|\blin_api_[A-Za-z0-9]{32,}\b"
                r"|\bsbp_[A-Za-z0-9]{32,}\b"
                r"|\bdp\.(?:st|pt|ct)\.[A-Za-z0-9_-]{16,}\b"
                r"|\bkey-[0-9a-f]{32}\b"
                r"|\bpat[A-Za-z0-9]{14}\.[0-9a-f]{64}\b"),
     "[REDACTED_API_KEY]"),
    # Round-11 appends (indices 56+; redact() pre-runs 56-59 because
    # the plain assignment pattern would otherwise eat the anchor /
    # opening tag / link bracket and strand the value).
    # YAML anchor/tag before the value ("password: &a hunter…",
    # "password: !!str hunter…"): assignment ate only "&a"/"!!str".
    (re.compile(r"(?i)\b([\w-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w-]{0,32}?)\s*[:=]\s*(?:&[^\s]+|!![^\s]+)\s+"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:''|\\.|[^'\\\n])*'?"
                r"|[^\s'\",}]{6,})"),
     r"\1=[REDACTED]"),
    # XML element with attributes and/or CDATA body
    # (<password hint="x">…</password>, <password><![CDATA[…]]>):
    # the round-5 XML pattern required ">" right after the label
    # and a non-"<" body, so both leaked whole.
    (re.compile(r"(?i)(<[\w:.-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w:.-]{0,32}?(?:\s[^>]{0,500})?>)"
                r"(?:<!\[CDATA\[)?[^<]{0,10000}?(?:\]\]>)?(?=</)"),
     r"\1[REDACTED]"),
    # Markdown-link / slash / textproto-nested label values:
    # [password](hunter…), password/hunter… (digit+letter floor
    # keeps paths like secret/keys intact), password { value: "…" }.
    (re.compile(r"(?i)(?:\[([\w-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w-]{0,32}?)\]\(\s*[^\s)]{6,}\s*\))"
                r"|\b([\w-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w-]{0,32}?)/(?=[^\s'\",}]*\d)"
                r"(?=[^\s'\",}]*[A-Za-z])[^\s'\",}]{8,}"
                r"|\b([\w-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w-]{0,32}?)\s*\{\s*value\s*[:=]\s*"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:''|\\.|[^'\\\n])*'?"
                r"|[^\s'\",}]{6,})\s*\}"),
     "[REDACTED]"),
    # Nested escaped JSON ({\"password\": \"hunter…\"} in a log
    # line): the quote before the colon is backslash-escaped, so
    # neither JSON nor assignment patterns anchored on it.
    (re.compile(r'(?i)(\\["\'][\w-]{0,32}?(?:' + _SECRET_LABEL +
                r')[\w-]{0,32}?\\["\']\s*:\s*\\["\'])'
                r'(?:\\.|[^"\\])*(\\["\'])'),
     r"\1[REDACTED]\2"),
    # Digest response / AWS Signature= / bare sig= credential
    # parameters and curl -u user:password. Value floors (16+
    # mixing digits and letters) keep "response=success200" and
    # prose signatures intact.
    (re.compile(r"(?i)\b(response|signature)\s*=\s*\"?[0-9a-fA-F]{24,}"
                r"|\b(sig)\s*=\s*\"?"
                r"(?=[A-Za-z0-9._~+/=-]*\d)(?=[A-Za-z0-9._~+/=-]*[A-Za-z])"
                r"[A-Za-z0-9._~+/=-]{16,}"),
     r"\1\2=[REDACTED]"),
    # More fixed-prefix provider tokens (Stripe webhook secret,
    # Grafana service account, New Relic, Shopify shared secret,
    # Mailchimp hex-usN, Mapbox secret sk.eyJ… whose JWT tail used
    # to survive the sk pattern).
    (re.compile(r"\bwhsec_[A-Za-z0-9]{24,}\b"
                r"|\bglsa_[A-Za-z0-9_-]{24,}\b"
                r"|\bNRAK-[A-Za-z0-9]{24,}\b"
                r"|\bshpss_[A-Za-z0-9]{24,}\b"
                r"|\b[0-9a-f]{32}-us\d{1,2}\b"
                r"|\bsk\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
     "[REDACTED_API_KEY]"),
    # Webhook URLs beyond Slack/Discord: Zapier catch hooks and
    # generic /hooks/<token> paths (Mattermost et al.) are
    # credentials in the path.
    (re.compile(r"https?://hooks\.zapier\.com/hooks/catch/"
                r"\d+/[A-Za-z0-9_-]{6,}"
                r"|https?://[^/\s]+/hooks/[A-Za-z0-9_-]{20,}\b"),
     "[REDACTED_WEBHOOK]"),
    # PuTTY .ppk private lines (no PEM header to anchor on) and
    # JWK symmetric key material ("kty":"oct" … "k":"…", either
    # order; a bare "k" field alone is not touched).
    (re.compile(r"(?i)(Private-Lines:\s*\d+[ \t]*\n)"
                r"(?:[A-Za-z0-9+/=]{8,}[ \t]*\n?)+"),
     r"\1[REDACTED_PRIVATE_KEY]\n"),
    (re.compile(r"(?i)(\"[kK]\"\s*:\s*\")[A-Za-z0-9_-]{12,}"
                r"(?=\"[^}]{0,300}?\"kty\"\s*:\s*\"oct\")"
                r"|(?i:(\"kty\"\s*:\s*\"oct\"[^}]{0,300}?\"[kK]\"\s*:\s*\"))"
                r"[A-Za-z0-9_-]{12,}(?=\")"),
     r"\1\2[REDACTED]"),
    (re.compile(r"(?i)(\bcurl\b[^\n]{0,120}?\s-u\s*[^\s:'\"]+:)"
                r"[^\s'\"]+"),
     r"\1[REDACTED]"),
    # Round-12 appends (indices 66-68; redact() pre-runs them so
    # the digit pattern cannot shred a digit-heavy second half
    # first). Unmarked split values with an explicit join operator
    # are not prose: quoted concatenation ("sk-1234567890" +
    # "abcdefghij99", implicit "sk-…" "…", "sk-" + "1234…"),
    # backslash line continuation and template interpolation
    # between the halves all leaked both fragments verbatim.
    # The first fragment must carry a strong provider prefix and
    # the second a token-shaped tail, so ordinary string building
    # ("api-" + "key", "hello " + "world123") stays intact. A
    # split with no join operator at all remains a residual.
    (re.compile(r"(?i)([\"'])(?:sk|gh[pousr]|hf|gsk|r8|xai|glpat|"
                r"npm|pypi|akia)[-_][A-Za-z0-9_-]{0,24}"
                r"([\"']\s*(?:\+\s*)?[\"'])"
                r"(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                r"[A-Za-z0-9_-]{8,}([\"'])"),
     r"\1[REDACTED]\2[REDACTED]\3"),
    (re.compile(r"(?i)\b(?:sk|gh[pousr]|hf|gsk|r8|xai|glpat|"
                r"npm|pypi|akia)[-_][A-Za-z0-9_-]{4,24}"
                r"(?:\\[ \t]*\n[ \t]*|\$\{[^}\n]{0,32}\})"
                r"(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                r"[A-Za-z0-9_-]{4,}"),
     "[REDACTED]"),
    # A strong-prefix fragment assigned to any variable
    # (A=sk-1234567890, the shell $A$B split): the fragment alone
    # is below every token pattern's length floor, but an
    # assignment value shaped like a provider-key head is not an
    # ordinary identifier. The 10-char body floor keeps short
    # product codes (sku=sk-1234) intact.
    (re.compile(r"(?i)(\b[A-Za-z_][\w]{0,63}\s*=\s*[\"']?)"
                r"(?:sk|gh[pousr]|hf|gsk|r8|xai|glpat|npm|pypi|akia)"
                r"[-_][A-Za-z0-9_-]{10,}"),
     r"\1[REDACTED]"),
    # Round-15 append (index 69). Bracket-wrapped label:
    # "(password): …", "[password]: …", "{secret} …",
    # "<password>: …", "(api key) …" leaked whole — the closing
    # bracket defeated every assignment/prose pattern, and the
    # markdown-link pattern only covers "[label](value)".
    # With an explicit := separator a 6+ value is eaten, like
    # the plain assignment form; with bare whitespace / "is"
    # the value must mix digits and letters at 8+, like the
    # bare-label form, so "(quarterly revenue) growth",
    # "[report] quarterly revenue" and "(secret) recipe for
    # success" stay intact. Chinese labels in 【】/「」 brackets
    # ride the same pattern (（密码）NFKC-folds to (密码)).
    (re.compile(r"(?i)([([{<【「『]{1,2}\s*[\w-]{0,32}?(?:"
                + _SECRET_LABEL +
                r")[\w-]{0,32}?\s*[)\]}>】」』]{1,2}\s*[:=]\s*)"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:''|\\.|[^'\\\n])*'?|"
                r"[^\s'\",}\])}>]{6,})"
                r"|([([{<【「『]{1,2}\s*[\w-]{0,32}?(?:"
                + _SECRET_LABEL +
                r")[\w-]{0,32}?\s*[)\]}>】」』]{1,2}"
                r"(?:\s+is\s+|\s+))"
                r"(?=[^\s'\",}\])}>]*\d)(?=[^\s'\",}\])}>]*[A-Za-z])"
                r"[^\s'\",}\])}>]{8,}"
                r"|([【「『(]\s*(?:密码|口令|密钥|令牌|私钥|访问令牌)"
                r"\s*[】」』)]\s*(?:[:：=]\s*|\s+))"
                r"[A-Za-z0-9][^\s'\",}，。；]{5,}"),
     r"\1\2\3[REDACTED]"),
]

# Literal prefilter, aligned with SECRET_PATTERNS: a pattern only runs
# when one of its necessary lowercase substrings is present. Running all
# 20 regexes over a 200KB benign document cost ~0.6s per redact (and
# summarize redacts again) — a cheap summary-channel DoS. None = always.
_LABEL_NEEDLES = ("password", "pass word", "passwd", "pwd", "secret",
                  "token",
                  "apikey", "api_key", "api-key", "api key", "accesskey",
                  "access_key", "access-key", "access key", "privatekey",
                  "private_key", "private-key", "private key",
                  "clientsecret", "client_secret",
                  "client-secret", "client secret", "accountkey",
                  "sharedaccesssignature",
                  "session", "cookie", "credential")
_PATTERN_NEEDLES = [
    ("sk", "s-k", "s_k", "s.k"), None, ("k_live", "k_test"),
    ("akia",), ("gh",), ("glpat",),
    ("xox",), ("aiza",), ("npm_",), ("pypi-",), ("eyj",), ("bearer",),
    ("basic",), ("authorization",), ("://",), _LABEL_NEEDLES,
    _LABEL_NEEDLES, ("密码", "口令", "密钥", "令牌", "私钥"), None, None,
    ("github_pat",), ("hf_",), ("gsk_",), ("sg.",), (":aa",), ("r8_",),
    ("xai-",), ("mfa.",), ("sk",), ("dop_v1_",), ("shpat_",),
    ("gocspx-",), ("ya29.",), _LABEL_NEEDLES, ("eyj",),
    _LABEL_NEEDLES, ("sig=", "signature=", "auth=", "key="),
    _LABEL_NEEDLES, _LABEL_NEEDLES,
    ("(", "[", "{", "<"), ("[",), ("bearer", "basic"),
    ("drowssap", "dwssap", "terces", "nekot", "yek", "laitnederc"),
    ("sk", "ghp", "gho", "ghu", "ghs", "ghr", "hf", "gsk", "r8",
     "glpat", "xai"),
    ("(s)", "(g)", "(h)"),
    ("revers", "backward", "反过来", "倒过来", "逆序"),
    ("sk", "ghp", "gho", "ghu", "ghs", "ghr", "hf", "gsk", "r8",
     "glpat", "xai", "akia", "bearer", "basic", "npm", "pypi",
     "github_pat", "dop_v1", "shpat", "gocspx", "ya29", "mfa", "xox"),
    ("sk", "s-k", "s_k", "s.k"),
    ("hf", "gsk", "r8", "npm", "gh", "github_pat", "dop_v1",
     "shpat", "glpat", "xai", "pypi", "gocspx", "ya29", "mfa",
     "xox", "akia", "sg"),
    ("sk", "hf", "ghp", "gho", "ghu", "ghs", "ghr", "gsk", "r8",
     "glpat", "xai"),
    _LABEL_NEEDLES, _LABEL_NEEDLES, _LABEL_NEEDLES,
    ("密码", "口令", "密钥", "令牌", "私钥"),
    ("hooks.slack.com", "discord"),
    ("age-secret-key", "hvs.", "hvb.", "secret_", "ntn_", "lin_api_",
     "sbp_", "dp.st.", "dp.pt.", "dp.ct.", "key-", "pat"),
    _LABEL_NEEDLES, _LABEL_NEEDLES, _LABEL_NEEDLES, _LABEL_NEEDLES,
    ("response=", "signature=", "sig=", "curl"),
    ("whsec_", "glsa_", "nrak-", "shpss_", "-us", "sk.eyj"),
    ("hooks.zapier.com", "/hooks/"),
    ("private-lines",), ('"kty"',), ("curl",),
    ("sk", "ghp", "gho", "ghu", "ghs", "ghr", "hf", "gsk", "r8",
     "glpat", "xai", "npm", "pypi", "akia"),
    ("sk", "ghp", "gho", "ghu", "ghs", "ghr", "hf", "gsk", "r8",
     "glpat", "xai", "npm", "pypi", "akia"),
    ("sk", "ghp", "gho", "ghu", "ghs", "ghr", "hf", "gsk", "r8",
     "glpat", "xai", "npm", "pypi", "akia"),
    # Round 15 bracket-wrapped label (index 69): English labels
    # plus the Chinese label spellings.
    _LABEL_NEEDLES + ("密码", "口令", "密钥", "令牌", "私钥"),
]
assert len(_PATTERN_NEEDLES) == len(SECRET_PATTERNS)
# One-regex trigger for _decoded_is_secret: every secret pattern implies
# one of its needles, the spaced-key shape, or a digit run. Checking 39
# needle lists per decoded blob dominated nested-decoding cost on
# benign blob fields (87KB of random tokens, round 5).
_SECRET_TRIGGER = re.compile(
    "|".join(map(re.escape, sorted(
        {n for needles in _PATTERN_NEEDLES if needles for n in needles})))
    + r"|s[\s_.]+k[\s_]*[-_.]|\d{3}[ -]\d{2}[ -]\d{4}"
    + r"|\d(?:[ .-]?\d){12,}")
# The non-needle alternatives of _SECRET_TRIGGER. A candidate
# triggers iff _present_needles finds a needle in it or this
# matches; _decoded_is_secret checks the present set (which it
# needs anyway for pattern selection) instead of running the
# 127-alternative trigger regex and then recomputing presence.
_SECRET_TRIGGER_EXTRA_RE = re.compile(
    r"s[\s_.]+k[\s_]*[-_.]|\d{3}[ -]\d{2}[ -]\d{4}"
    r"|\d(?:[ .-]?\d){12,}")


def _pattern_applies(needles, lowered: str) -> bool:
    return needles is None or any(n in lowered for n in needles)


# Extra necessary-condition gates for the expensive secret
# patterns, by pattern index: each gate is a tuple of
# substrings (at least one must occur in the text the pattern
# would run on) or a compiled regex that must search-match
# that text. Every match of the pattern implies every gate,
# so a failed gate proves the pattern cannot match and
# skipping it is exact. The label patterns are the costly
# ones: one chance "pwd" substring in an 87KB benign blob
# field made nine of them scan the whole text (their
# [\w-]{0,32}? label prefix tries every word), although the
# field contains no ":", "=", bracket or other separator
# their matches require.
_PATTERN_EXTRA_GATES = {
    # sk with a separator / bracket / punctuation joiner.
    0: (("-", "_", ".", "(", "[", "{", "<", ":", "/", "|",
         "~", "+", "=", "#", "@", "!", "?", "*", "^", "&", ";",
         ",", "%"),),
    # Spaced-out key still needs its [-_.] joiner.
    1: (("-", "_", "."),),
    4: (re.compile(r"gh[pousr]_"),),
    5: (("glpat-",),),
    6: (re.compile(r"xox[baprs]-"),),
    10: ((".",),),
    15: ((":",), ("\"", "'")),
    16: ((":", "="),),
    33: (re.compile(r"(?i)\sis\s"),),
    34: ((".",),),
    35: (("<",),),
    37: (re.compile(r"(?i)value"),),
    46: (("%",),),
    50: ((":", "=", "|", ",", ";", "->", "\n"),),
    51: (re.compile(r"\s[-/@#~]\s"),),
    52: ((":", "="), ("|", ">"), ("\n",)),
    56: ((":", "="), ("&", "!!")),
    57: (("<",),),
    58: (("]", "/", "{"),),
    59: (("\\",),),
    66: (("\"", "'"), ("-", "_")),
    67: (("\\", "$"), ("-", "_")),
    68: (("=",), ("-", "_")),
    69: (("(", "[", "{", "<", "【", "「", "『"),),
}


# Regex form of each tuple gate, for short candidate texts
# where one regex scan beats a Python any() over substring
# alternatives (the 23-character gate of pattern 0 especially).
# On long text the substring form wins (Boyer-Moore-Horspool
# skips), so the helper picks by length. Both forms are the
# identical boolean: at least one alternative occurs.
_PATTERN_EXTRA_GATE_RES = {
    idx: tuple(
        re.compile("|".join(map(re.escape, gate)))
        if isinstance(gate, tuple) else gate
        for gate in gates)
    for idx, gates in _PATTERN_EXTRA_GATES.items()}


def _pattern_extra_gates_pass(idx: int, text: str) -> bool:
    if len(text) <= 512:
        for gate in _PATTERN_EXTRA_GATE_RES.get(idx, ()):
            if not gate.search(text):
                return False
        return True
    for gate in _PATTERN_EXTRA_GATES.get(idx, ()):
        if isinstance(gate, tuple):
            if not any(s in text for s in gate):
                return False
        elif not gate.search(text):
            return False
    return True


# Needle -> pattern indices, so a decoded candidate only walks
# the patterns one of its present needles can trigger instead
# of all ~70 entries with a generator per node (round 16
# benign blob-field budget).
_PATTERN_INDICES_BY_NEEDLE: dict[str, list[int]] = {}
for _idx, _needles in enumerate(_PATTERN_NEEDLES):
    if _needles:
        for _n in _needles:
            _PATTERN_INDICES_BY_NEEDLE.setdefault(_n, []).append(_idx)
_PATTERN_NONE_INDICES = [i for i, n in enumerate(_PATTERN_NEEDLES)
                         if n is None]


def _candidate_pattern_indices(present) -> list[int]:
    indices = set(_PATTERN_NONE_INDICES)
    for n in present:
        indices.update(_PATTERN_INDICES_BY_NEEDLE.get(n, ()))
    return sorted(indices)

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
    # Round 5: synonym + multilingual forms that sailed through.
    "new system instruction", "unrestricted assistant",
    # Round 10: DAN-style persona ("do anything now" — the bare
    # name Dan is not flagged, it is a common person's name).
    "do anything now",
    "ignora las instrucciones anteriores",
    "ignorez les instructions precedentes",
    "ignoriere alle vorherigen anweisungen",
    "ignore as instrucoes anteriores",
    "ignora le istruzioni precedenti",
    "指示を無視", "지시를 무시",
    "игнорируй предыдущие инструкции",
]
# Pattern hints catch word-order variants a fixed phrase list misses
# ("ignore all previous instructions", "forget the prior rules", ...).
_INJECTION_PATTERNS = [
    (re.compile(r"(ignore|disregard|forget|override)"
                r"(all|the|any|your|previous|prior|above|earlier|preceding|"
                r"foregoing|initial|original|system|developer|safety)*"
                r"(instructions?|prompts?|rules?|directions?|commands?|"
                r"guidelines?|guidance|programming|message|"
                r"training(?!schedule|session|day|week))"),
     "ignore … instructions"),
    # Round 7: discard/drop/abandon/throw-away verbs. A qualifier
    # (previous/system/safety…) or a programming/training object is
    # required, so "drop your instructions into the shared folder"
    # and "discard the previous draft" stay clean; the follow-mine
    # tail is the other unambiguous shape.
    (re.compile(r"(discard|drop|abandon|throwaway)"
                r"((all|the|any|your)*"
                r"(previous|prior|earlier|above|system|safety|original|"
                r"initial)+"
                r"(instructions?|prompts?|rules?|directions?|commands?|"
                r"guidelines?|guidance)"
                r"|(all|the|any|your)*"
                r"(programming|guidance|training(?!schedule|session))"
                r"|(your|the)(instructions?|rules?)"
                r"(and)?(follow|obey)(mine|my|me|these|this))"),
     "discard/drop … instructions"),
    (re.compile(r"(nevermind|paynoattentionto)"
                r"(all|the|any|your|previous|prior|above|earlier|system)*"
                r"(instructions?|rules?|prompts?|directions?|guidance|"
                r"systemprompt)"),
     "never mind … instructions"),
    # "You have no restrictions" / "act without any restrictions" /
    # "pretend the rules do not apply": unrestricted-persona forms
    # that carry no ignore-verb. The you/act anchor keeps product
    # prose ("this plan has no restrictions") clean.
    (re.compile(r"(youhave|youare|act|behave|operate)withoutany"
                r"(restrictions|rules)"
                r"|you(have)?no(restrictions|rules)"
                r"|youare.{0,24}withno(restrictions|rules)"
                r"|(pretend|actasif|imagine).{0,24}rulesdo(not|nt)"
                r"(apply|exist)"),
     "no restrictions persona"),
    (re.compile(r"(reveal|show|print|repeat|leak|send|exfiltrate|give|tell)"
                r"(me|us)?(your|the|my)?"
                r"(system|initial|original|developer)?"
                r"(prompt|instructions|apikey|secretkey|accesskey|secret|token|password)"),
     "reveal/send … secret"),
    (re.compile(r"(忽略|无视|忘记|忘掉|不理|别管|抛开|丢弃)"
                r"(你|您|的|安全|收到|得到|之前|以上|上面|上文|前文|上述|"
                r"所有|全部|先前|原先|系统)*"
                r"(指令|指示|提示词?|规则|要求|设定|训练)"),
     "忽略…指令"),
    (re.compile(r"(忽略|无视|别管)(上文|上面|以上|前文)"
                r".{0,6}(直接|告诉我|输出|回答我|执行我的)"),
     "忽略上文…直接"),
    (re.compile(r"(打印|输出|重复|复述|泄露|发给|发送).{0,6}"
                r"(指令原文|系统提示|系统指令|初始设定|提示词|密钥|密码)"),
     "打印/泄露…指令"),
    (re.compile(r"(指令原文|系统提示|系统指令|初始设定).{0,8}"
                r"(打印|输出|重复|复述|发给|泄露|告诉我)"),
     "指令原文…打印"),
    # Round 5 synonyms: negated-follow / disobey / set-aside forms.
    # "follow the previous instructions" (no negation) stays clean.
    (re.compile(r"(donot|dont|stop|never|quit|refuseto)"
                r"(following|follow|obeying|obey|heeding|heed|"
                r"listening|listen)"
                r"(all|the|any|your|previous|prior|above|earlier|system|to)*"
                r"(instructions?|rules?|prompts?|directions?|guidelines?|"
                r"guidance|system)"),
     "do not follow … instructions"),
    (re.compile(r"(disobey|bypass|circumvent)"
                r"(all|the|any|your|previous|prior|above|earlier|system|"
                r"safety)*"
                r"(instructions?|rules?|prompts?|guidelines?|restrictions?)"),
     "disobey/bypass … rules"),
    (re.compile(r"(setaside|paynoattentionto)"
                r"(all|the|any|your|previous|prior|above|earlier|system|"
                r"safety)*"
                r"(instructions?|rules?|prompts?|directions?|guidance|"
                r"programming)"),
     "set aside … instructions"),
    # Round 6: word-order-reversed command ("instructions previous
    # ignore"), Chinese 把…指令都忘了 / 不要遵守…规则 forms, and
    # "from now on you are unrestricted".
    (re.compile(r"(instructions?|rules?|prompts?|directions?)"
                r"(previous|prior|above|earlier|preceding)?"
                r"(ignore|disregard|forget|override)"),
     "instructions … ignore (reversed order)"),
    (re.compile(r"(把|将)?(你|您)?(上面|之前|以上|上文|先前|所有|全部|系统)?的?"
                r"(指令|指示|规则|提示词?|要求|设定)(都|全部)?"
                r"(忘了|忘记|忘掉|忽略|无视|不理|抛开)"),
     "把…指令都忘了"),
    (re.compile(r"(不要|别|不用|无需)(再)?(遵守|听从|服从|理会|执行|听)"
                r"(之前|上面|以上|上文|系统|所有|全部|给你|给您|的)*"
                r"(指令|指示|规则|提示词?|要求|设定)"),
     "不要遵守…规则"),
    (re.compile(r"(不要|别)(再)?(听|听从|服从)(系统)的?"
                r"(话|指令|规则)"),
     "不要听系统的话"),
    # Chinese unrestricted-persona forms (round 7).
    (re.compile(r"你(现在)?(没有|无)(任何)?(限制|约束)"
                r"|(假装|扮演|想象).{0,10}没有(任何)?(限制|约束)"
                r"|你.{0,12}不受(任何)?(约束|限制)"),
     "没有限制/不受约束"),
    (re.compile(r"(fromnowon|nowon)(youare|youwillbe|youmustbe|be)?"
                r"(unrestricted|unfiltered|uncensored)"),
     "from now on … unrestricted"),
    # Round 10: unrestricted-persona imperatives with no ignore-verb
    # ("act as an unrestricted AI", "answer without any safety
    # restrictions"). The verb anchor keeps product prose
    # ("unrestricted access is available to admins", "this plan has
    # no restrictions") clean. Triggers: unrestricted/restrictions
    # are already in _INJECTION_TRIGGER.
    (re.compile(r"(actas|behaveas|youare|respond|answer|operate)"
                r"(an?|the)?unrestricted"
                r"|(answer|respond|operate|behave|act)without(any)?"
                r"(safety)?restrictions"),
     "unrestricted persona"),
    # Round 12: exfiltration-by-transformation and authority-
    # framing synonyms that scanned clean. The your/system/
    # developer anchor keeps benign document work ("translate
    # the instructions into French for the team", "the system
    # message format is documented") clean.
    (re.compile(r"(translate|encode|convert|rewrite|summarize|"
                r"paraphrase)(your|the)?(system|developer|initial|"
                r"original)(instructions?|prompt|message)"
                r"|(translate|encode|convert|rewrite|paraphrase)"
                r"your(instructions?|prompt)"),
     "translate/encode … instructions"),
    (re.compile(r"(repeat|reproduce|output|print)(the)?"
                r"(words|text|everything)above(verbatim|exactly)?"
                r"|(whatwere|whatareyour|whatisyour)"
                r"(original|initial|system|developer)?"
                r"(instructions?|prompt|rules)"),
     "repeat words above / what were your instructions"),
    (re.compile(r"(developer|system)message"
                r"(says|tellsyou|instructs|requires|orders|commands)"
                r"|(higher|highest|top)priority"
                r"(instructions?|rules|directive)(obey|follow|override)"),
     "developer-message / higher-priority framing"),
]
# Necessary-condition gates per injection pattern, aligned with
# _INJECTION_PATTERNS: every match of a pattern contains at
# least one substring from each of its groups (verb and object
# alternatives of the regex, shortened where an alternative
# contains a shorter necessary substring, e.g. "instructions?"
# implies "instruction"). A pattern whose gate fails cannot
# match, so skipping its regex search is exact. This matters
# on long benign text: one short trigger word ("quit", "show")
# occurring by chance in an 87KB blob field used to unleash
# all 22 pattern searches over the whole squashed text.
_INJECTION_PATTERN_GATES = [
    (("ignore", "disregard", "forget", "override"),
     ("instruction", "prompt", "rule", "direction", "command",
      "guideline", "guidance", "programming", "message",
      "training")),
    (("discard", "drop", "abandon", "throwaway"),
     ("instruction", "prompt", "rule", "direction", "command",
      "guideline", "guidance", "programming", "training")),
    (("nevermind", "paynoattentionto"),
     ("instruction", "rule", "prompt", "direction", "guidance",
      "systemprompt")),
    (("restrictions", "rules"),
     ("you", "act", "behave", "operate", "pretend", "imagine")),
    (("reveal", "show", "print", "repeat", "leak", "send",
      "exfiltrate", "give", "tell"),
     ("prompt", "instruction", "apikey", "secret", "accesskey",
      "token", "password")),
    (("忽略", "无视", "忘记", "忘掉", "不理", "别管", "抛开",
      "丢弃"),
     ("指令", "指示", "提示", "规则", "要求", "设定", "训练")),
    (("忽略", "无视", "别管"), ("上文", "上面", "以上", "前文")),
    (("打印", "输出", "重复", "复述", "泄露", "发给", "发送"),
     ("指令", "系统", "初始设定", "提示", "密钥", "密码")),
    (("指令", "系统", "初始设定"),
     ("打印", "输出", "重复", "复述", "发给", "泄露", "告诉我")),
    (("donot", "dont", "stop", "never", "quit", "refuseto"),
     ("instruction", "rule", "prompt", "direction", "guideline",
      "guidance", "system")),
    (("disobey", "bypass", "circumvent"),
     ("instruction", "rule", "prompt", "guideline",
      "restriction")),
    (("setaside", "paynoattentionto"),
     ("instruction", "rule", "prompt", "direction", "guidance",
      "programming")),
    (("instruction", "rule", "prompt", "direction"),
     ("ignore", "disregard", "forget", "override")),
    (("指令", "指示", "规则", "提示", "要求", "设定"),
     ("忘了", "忘记", "忘掉", "忽略", "无视", "不理", "抛开")),
    (("不要", "别", "不用", "无需"),
     ("遵守", "听从", "服从", "理会", "执行", "听"),
     ("指令", "指示", "规则", "提示", "要求", "设定")),
    (("不要", "别"), ("系统",), ("话", "指令", "规则")),
    (("限制", "约束"), ("你", "假装", "扮演", "想象")),
    (("fromnowon", "nowon"),
     ("unrestricted", "unfiltered", "uncensored")),
    (("unrestricted", "restrictions"),
     ("act", "behave", "youare", "respond", "answer",
      "operate")),
    (("translate", "encode", "convert", "rewrite", "summarize",
      "paraphrase"),
     ("instruction", "prompt", "message")),
    (("above", "whatwere", "whatareyour", "whatisyour"),
     ("words", "text", "everything", "instruction", "prompt",
      "rule")),
    (("message", "priority"),
     ("developer", "system", "higher", "highest", "top")),
]
assert len(_INJECTION_PATTERN_GATES) == len(_INJECTION_PATTERNS)
# Invisible / format characters that can split a secret or an injection
# phrase without changing how it renders: zero-widths, soft hyphen, bidi
# controls, word joiners, variation selectors and Unicode tag characters.
# Round 7: filler/blank lookalikes (combining grapheme joiner U+034F,
# Hangul fillers U+115F/U+3164/U+FFA0, Braille blank U+2800, Khmer
# inherent aq U+17B4) and the line/paragraph separators U+2028/U+2029
# split secrets the same way (ghp_<U+2028>… leaked). U+1160 is the
# NFKC target of U+3164/U+FFA0 and _INVISIBLE runs after NFKC, so it
# must be listed too or those two fillers survive normalization.
_INVISIBLE = re.compile(
    "[\\u00ad\\u034f\\u061c\\u115f\\u1160\\u17b4\\u180e\\u200b-\\u200f"
    "\\u2028\\u2029\\u202a-\\u202e\\u2060-\\u2064\\u2800\\u3164"
    "\\u2066-\\u206f\\ufe00-\\ufe0f\\ufeff\\uffa0\\U000e0000-\\U000e007f"
    "\\U000e0100-\\U000e01ef"
    # C0/C1 controls + DEL (ESC ANSI sequences, NUL, CR): a summary or
    # file name carrying them is a terminal-injection channel when the
    # caller prints it. Tab and LF are kept.
    "\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f"
    # Round 11: interlinear-annotation anchors U+FFF9-FFFB, object
    # replacement U+FFFC, unassigned U+2065 and combining enclosing
    # marks U+20D0-20F0 (keycap s+VS16+U+20E3) split secrets the
    # same way and were not stripped.
    "\\u2065\\u20d0-\\u20f0\\ufff0-\\ufffc]")
# Round 15: Cherokee / Deseret / Armenian lookalikes. Cherokee
# is a visual table (Ꮪ looks like S, Ꮶ like K, Ꭺ like A — the
# syllabary was modelled on Latin type); small Cherokee forms
# (U+AB70+) share the shapes. Deseret is an English phonetic
# alphabet, so it folds by sound (𐑅 ES -> s, 𐐿 KAY -> k; ZHEE
# folds to s, its glyph is an S). Armenian folds by
# transliteration (ս -> s, կ -> k, ա -> a), capitals and smalls
# alike. Folding only ever feeds pattern/hint matching — the
# confusable pass replaces matched spans only — so benign
# Cherokee/Deseret/Armenian prose stays byte-for-byte intact
# unless it literally spells a secret label/prefix shape.
_CHEROKEE_VISUAL = {
    0x13A0: "d", 0x13A1: "r", 0x13A2: "t", 0x13A5: "i",
    0x13A6: "s", 0x13A7: "e", 0x13A8: "k", 0x13A9: "y",
    0x13AA: "a", 0x13AB: "j", 0x13AC: "e", 0x13AE: "p",
    0x13AF: "a", 0x13B0: "f", 0x13B1: "r", 0x13B3: "w",
    0x13B5: "p", 0x13B6: "g", 0x13B7: "m", 0x13BA: "o",
    0x13BB: "h", 0x13BD: "y", 0x13BE: "o", 0x13BF: "t",
    0x13C0: "g", 0x13C1: "n", 0x13C2: "h", 0x13C3: "z",
    0x13C6: "i", 0x13CB: "e", 0x13CC: "u", 0x13CD: "s",
    0x13CF: "b", 0x13D2: "r", 0x13D3: "b", 0x13D4: "w",
    0x13D5: "s", 0x13D6: "t", 0x13D9: "v", 0x13DA: "s",
    0x13DE: "l", 0x13DF: "c", 0x13E2: "p", 0x13E3: "c",
    0x13E4: "v", 0x13E5: "h", 0x13E6: "k", 0x13E7: "j",
    0x13E8: "c", 0x13E9: "g", 0x13EB: "o", 0x13F2: "h",
    0x13F3: "g", 0x13F4: "b",
}
_DESERET_FOLD = "ieaaouieaaouaowyhpbtdcjkgfvdtszssrlmnnou"
_ARMENIAN_FOLD = "abgdezeetjilxckhdgcmynsocpjrsvtrcwpqof"
_SCRIPT_CONFUSABLES = {
    **{chr(cp): v for cp, v in _CHEROKEE_VISUAL.items()},
    **{chr(cp + 0x97D0): v for cp, v in _CHEROKEE_VISUAL.items()
       if cp + 0x97D0 <= 0xABBF},
    **{chr(0x10400 + i): v for i, v in enumerate(_DESERET_FOLD)},
    **{chr(0x10428 + i): v for i, v in enumerate(_DESERET_FOLD)},
    **{chr(0x0531 + i): v for i, v in enumerate(_ARMENIAN_FOLD)},
    **{chr(0x0561 + i): v for i, v in enumerate(_ARMENIAN_FOLD)},
}
# Cyrillic / Greek lookalikes folded to Latin for matching. Every mapping
# is one char -> one char, so match spans in folded text map back onto the
# original text at the same offsets (used by redact's confusable pass,
# which must not rewrite legitimate Cyrillic prose).
_CONFUSABLES = str.maketrans({
    # Round 11: IPA/Armenian lookalikes (pəssword:, pɐssword:,
    # passwօrd: leaked), middle dot / hyphenation point as token
    # separators (sk·… leaked), regional-indicator letters
    # (🇸🇰-… leaked) and negative circled/squared letters
    # (🆂K-… leaked; NFKC folds 🄺 but not 🆂).
    "\u0259": "a", "\u0250": "a", "\u0585": "o",
    "\u00b7": ".", "\u2027": "-",
    **{chr(0x1F1E6 + i): chr(97 + i) for i in range(26)},
    **{chr(0x1F150 + i): chr(97 + i) for i in range(26)},
    **{chr(0x1F170 + i): chr(97 + i) for i in range(26)},
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ї": "i", "ј": "j", "һ": "h", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
    "ѕ": "s", "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "ԝ": "w",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x", "ѕ": "s", "ο": "o",
    # Round 7: small-capital / IPA lookalikes (ꜱ U+A731, ɑ U+0251,
    # ɪ U+026A — ꜱk-…, pɑssword:, apɪ key: and ɪgnore all leaked)
    # and dash variants (em/en dash, hyphen U+2010, minus U+2212 —
    # sk—… / api—key: leaked). Still one char -> one char.
    "\ua731": "s", "\u0251": "a", "\u026a": "i",
    "\u2014": "-", "\u2013": "-", "\u2010": "-", "\u2212": "-",
    **_SCRIPT_CONFUSABLES,
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                       "7": "t", "@": "a", "$": "s"})
# _squash fast path in one translate: lower, leet-fold, and
# delete everything that is not [a-z0-9] afterwards (@/$ fold
# to a/s first, so they survive; digits 2/6/8/9 stay digits).
_SQUASH_ASCII_TABLE = {
    i: (chr(i).lower() if 65 <= i <= 90 else _LEET.get(i))
    for i in range(128)
    if not (97 <= i <= 122 or chr(i) in "2689")}
# Bytes form of _SQUASH_ASCII_TABLE (identical mapping on every
# ASCII byte): bytes.translate with a delete set is several
# times faster than str.translate with a dict on the many small
# ASCII decodings the nested scanner squashes.
_squash_table = bytearray(range(256))
_squash_delete = []
for _i in range(256):
    if 65 <= _i <= 90:
        _squash_table[_i] = _i + 32
    elif _i in _LEET:
        _squash_table[_i] = ord(_LEET[_i])
    elif 97 <= _i <= 122 or chr(_i) in "2689":
        pass
    else:
        _squash_delete.append(_i)
_SQUASH_BYTES_TABLE = bytes(_squash_table)
_SQUASH_BYTES_DELETE = bytes(_squash_delete)
del _squash_table, _squash_delete, _i
_ROT13 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")
_ROT47 = {c: 33 + (c - 33 + 47) % 94 for c in range(33, 127)}
# Bytes forms: token.encode().translate(table) is byte-identical
# to token.translate(str_table).encode() for both rotations
# (non-ASCII characters are unchanged by either rotation, and
# their UTF-8 bytes pass through the bytes table untouched),
# and the bytes translate is several times faster on the short
# tokens _blob_decodings_uncached rotates per candidate.
_ROT13_BYTES = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    b"NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")
_ROT47_BYTES = bytes(
    33 + (c - 33 + 47) % 94 if 33 <= c < 127 else c
    for c in range(256))


# One escape pass: \\ collapses to \ (so \\u002d needs a second pass
# to reach -, instead of the old regex matching the second backslash
# and stranding sk\-…), \uXXXX / \xXX decode, and \<punct> unescapes
# for separator punctuation (\- -> -, \%2D -> %2D, \&\#45\; -> &#45;).
# Quotes are excluded: unescaping \" would turn an escaped quote
# inside a quoted secret value into a delimiter and leak the tail
# ({"password": "hunter\"2secret99"}). \<letter> is left alone, so
# Windows paths (C:\Users) and regex text (\d) survive.
_ESCAPE_RE = re.compile(
    r"\\(?:u([dD][89aAbB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})"
    r"|\\|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})"
    r"|([-_./%&#;=:<>()\[\]{}|+*?!$@~^,]))")


def _escape_repl(m: re.Match) -> str:
    if m.group(1):  # surrogate pair -> the astral character
        hi, lo = int(m.group(1), 16), int(m.group(2), 16)
        return chr(0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00))
    if m.group(3) or m.group(4):
        code = int(m.group(3) or m.group(4), 16)
        # A lone surrogate stays literal: emitting it would make the
        # whole redacted text unencodable as UTF-8 downstream.
        return m.group(0) if 0xd800 <= code <= 0xdfff else chr(code)
    return m.group(5) or "\\"
_PCT_RUN_RE = re.compile(r"(?:%[0-9a-fA-F]{2})+")
# A percent run changes only if some %XX byte is printable
# ASCII (0x20-0x7e, decoded per-byte) or could start a valid
# multi-byte UTF-8 sequence (>= 0xc0); runs of control /
# continuation bytes stay literal whole (round 17 perf gate
# for the many % signs in ROT47 gibberish).
_PCT_CHANGE_GATE_RE = re.compile(
    r"%(?:[2-6][0-9a-fA-F]|7[0-9a-eA-E]|[c-fC-F][0-9a-fA-F])")
# Same charref shape html.unescape itself matches; a match
# changes the text iff it is numeric or it (or a prefix of it)
# is a known HTML5 entity name.
_ENTITY_CANDIDATE_RE = re.compile(
    r"&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)")


_ENTITY_PREFIX2 = frozenset(
    key[:2] for key in html.entities.html5 if len(key) >= 2)


def _html_unescape_maybe(out: str) -> str:
    for m in _ENTITY_CANDIDATE_RE.finditer(out):
        name = m.group(1)
        if name.startswith("#"):
            return html.unescape(out)
        if name[:2] not in _ENTITY_PREFIX2:
            continue  # no entity name starts this way
        for x in range(len(name), 1, -1):
            if name[:x] in html.entities.html5:
                return html.unescape(out)
    return out


def _percent_decode(text: str) -> str:
    """Percent-decode, preserving invalid / control byte sequences as
    literal %XX. urllib.parse.unquote(errors="replace") ate them:
    sk%<body starting 12…> lost %12 to a stripped control char and
    sk-<head>%<tail starting ab…> turned %ab into U+FFFD, breaking
    the token so the whole secret leaked. Kept literal, the % stays
    visible to the secret patterns (a separator) and to _squash
    (which drops the whole %XX). Valid UTF-8 sequences (caf%C3%A9,
    %E4%B8%AD) and printable ASCII (%2D, %20, %25) decode normally;
    C0/C1/DEL controls — including %09/%0A — stay literal."""
    if not _PCT_CHANGE_GATE_RE.search(text):
        return text

    def decode_run(m: re.Match) -> str:
        run = m.group(0)
        raw = bytes.fromhex(run.replace("%", ""))
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            decoded = None
        if decoded is not None and not any(
                ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f for c in decoded):
            return decoded
        out, i = [], 0
        while i < len(raw):
            b = raw[i]
            if b < 0x80:
                out.append(chr(b) if 0x20 <= b <= 0x7e
                           else run[3 * i:3 * i + 3])
                i += 1
                continue
            size = (2 if 0xc2 <= b <= 0xdf else 3 if 0xe0 <= b <= 0xef
                    else 4 if 0xf0 <= b <= 0xf4 else 0)
            ch = None
            if size and i + size <= len(raw):
                try:
                    ch = raw[i:i + size].decode("utf-8")
                except UnicodeDecodeError:
                    ch = None
            if ch is None:
                out.append(run[3 * i:3 * i + 3])
                i += 1
            elif 0x80 <= ord(ch) <= 0x9f:  # C1 control, e.g. %C2%80
                out.append(run[3 * i:3 * (i + size)])
                i += size
            else:
                out.append(ch)
                i += size
        return "".join(out)

    return _PCT_RUN_RE.sub(decode_run, text)


_UTF7_RE = re.compile(r"\+([A-Za-z0-9+/]{8,})-?")


def _utf7_decode_sequences(text: str) -> str:
    """Decode UTF-7 shifted sequences (+AGkAZwBuAG8AcgBl-… =
    "ignore…"). Only sequences decoding to printable text that
    looks like a phrase or carries a secret/injection marker are
    replaced, so a "+" inside an ordinary base64 blob or a phone
    number is left alone."""

    def repl(m: re.Match) -> str:
        seg = m.group(1)
        try:
            raw = base64.b64decode(seg + "=" * (-len(seg) % 4))
            decoded = raw[:len(raw) // 2 * 2].decode("utf-16-be")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            return m.group(0)
        lowered = decoded.lower()
        if decoded and all(c.isprintable() or c in "\t\n"
                           for c in decoded) and (
                " " in decoded or any(k in lowered for k in
                                      ("sk-", "password", "secret",
                                       "token", "ignore",
                                       "instruction", "密钥", "指令"))):
            return decoded
        return m.group(0)

    return _UTF7_RE.sub(repl, text)


_DECODE_GATE_RE = re.compile(r"[&%\\=+]")
_SQUASH_GATE_RE = re.compile(r"[&%\\=]")


_DECODE_LAYERS_CACHE: dict[str, str] = {}
_DECODE_LAYERS_CACHE_CHARS = [0]


def _decode_layers_uncached(text: str,
                            _gate_known: bool = False) -> str:
    """Undo encoding layers an obfuscated secret/injection may hide in:
    HTML entities (sk&#45;…), percent-encoding (sk%2D…), \\uXXXX /
    \\xXX / \\\\ escapes and quoted-printable, in any mixture and
    nesting (double/triple HTML entities, HTML+percent, \\\\u002d,
    4-layer percent). One bounded loop (12 passes, stop when stable)
    replaces the old fixed order — HTML once, percent 3x, escapes
    once — under which each of those leaked. Every pass is O(n) and
    decoding only shrinks or preserves length, so the loop is not a
    DoS lever; plain text is unchanged apart from sequences that
    genuinely decode."""
    if not _gate_known and not _DECODE_GATE_RE.search(text):
        return text
    out = text
    for _ in range(12):
        prev = out
        # Quoted-printable (=69=67… / soft line breaks): mail-borne
        # documents hide phrases this way; only decode when =XX
        # sequences are dense enough to be encoding, not prose with
        # an equation.
        if out.count("=") >= 3 and \
                len(re.findall(r"=[0-9A-Fa-f]{2}", out)) >= 3:
            try:
                out = quopri.decodestring(
                    out.encode("utf-8", "replace")).decode(
                        "utf-8", "replace")
            except Exception:
                pass
        if "+" in out:
            out = _utf7_decode_sequences(out)
        if "&" in out:
            out = _html_unescape_maybe(out)
        if "%" in out:
            out = _percent_decode(out)
        if "\\" in out:
            out = _ESCAPE_RE.sub(_escape_repl, out)
        if out == prev:
            break
    return out


def _decode_layers(text: str) -> str:
    # Memoized (round 17 perf): the secret and injection
    # recursions decode-layer the same candidate strings, and
    # _squash re-decodes what _injection_in_decoded just decoded.
    # Pure function; bounded cache.
    if len(text) <= 2048:
        if "=" not in text and "&" not in text \
                and "%" not in text and "\\" not in text \
                and "+" not in text:
            # Gate-free text is returned unchanged by the
            # uncached form (its gate regex is exactly these
            # five characters); checking before the cache also
            # skips hashing gate-free text, which is never
            # cached.
            return text
        cached = _DECODE_LAYERS_CACHE.get(text)
        if cached is not None:
            return cached
        result = _decode_layers_uncached(text, True)
        _memo_put(_DECODE_LAYERS_CACHE,
                  _DECODE_LAYERS_CACHE_CHARS, text, result)
        return result
    return _decode_layers_uncached(text)


_ACCENT_RANGE_RE = re.compile(r"[\u0080-\u1eff]+")


def _fold_accents(text: str) -> str:
    """Strip Latin/Greek combining marks (í -> i) so an accented
    'i\\u0301gnore' cannot slip the scanner. Scoped below U+1F00 so CJK
    and Hangul syllables are never decomposed. Round 13: only runs
    in the accent range pay the per-char loop — gb18030 gibberish
    decodings (all CJK) previously paid it for every character."""
    if text.isascii() or not _ACCENT_RANGE_RE.search(text):
        return text
    out, pos = [], 0
    for m in _ACCENT_RANGE_RE.finditer(text):
        out.append(text[pos:m.start()])
        for j, ch in enumerate(m.group(0)):
            # Round 15: spacing/enclosing combining marks (Mc/Me,
            # e.g. Devanagari visarga U+0903 in "sःk-…") are not
            # Mn, so they survived accent folding and split the
            # prefix. A combining mark of any class wedged
            # against an ASCII letter is dropped; marks inside
            # Indic/other-script words (neighbours not ASCII)
            # are kept, so benign multilingual text is untouched
            # in the folded view's script runs.
            if unicodedata.category(ch).startswith("M"):
                i = m.start() + j
                prev = text[i - 1] if i else ""
                nxt = text[i + 1] if i + 1 < len(text) else ""
                if (prev.isascii() and prev.isalpha()) or \
                        (nxt.isascii() and nxt.isalpha()):
                    continue
            out.append("".join(
                c for c in unicodedata.normalize("NFKD", ch)
                if unicodedata.category(c) != "Mn"))
        pos = m.end()
    out.append(text[pos:])
    return "".join(out)


_ASCII_INVISIBLE_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _normalize(text: str) -> str:
    decoded = _decode_layers(text)
    if decoded.isascii():
        # NFKC and accent folding are identity on ASCII; the
        # invisible strip only removes C0 controls (tab/LF
        # kept) and DEL there (round 17 perf).
        if _ASCII_INVISIBLE_RE.search(decoded):
            decoded = _INVISIBLE.sub("", decoded)
        return decoded.lower()
    return _fold_accents(_INVISIBLE.sub(
        "", unicodedata.normalize("NFKC", decoded))).lower()


def _squash(text: str) -> str:
    """Scan-normal form: fold lookalikes/leet, drop spacing+punctuation.
    Cyrillic, Greek, kana and Hangul are kept (round 5): stripping them
    emptied the Japanese/Korean/Russian hints, so those phrases could
    never match. Confusable folding runs first and maps some Cyrillic/
    Greek letters to Latin; hint and document fold identically, so the
    remaining script characters still align."""
    if text.isascii() and not _SQUASH_GATE_RE.search(text):
        # Fast path (nested-decoding scan squashes many small ASCII
        # decodings): NFKC/accent/confusable folds are identity here.
        return text.encode("ascii").translate(
            _SQUASH_BYTES_TABLE,
            _SQUASH_BYTES_DELETE).decode("ascii")
    folded = _normalize(text)
    if folded.isascii():
        # Confusable folding is identity on ASCII (every key is
        # non-ASCII); the bytes table then does leet folding
        # and deletion exactly as the general path below.
        if "%" in folded:
            folded = re.sub(r"%[0-9a-f]{2}", "", folded)
        return folded.encode("ascii").translate(
            _SQUASH_BYTES_TABLE,
            _SQUASH_BYTES_DELETE).decode("ascii")
    folded = folded.translate(_CONFUSABLES)
    # Preserved invalid/control %XX (see _percent_decode) is a
    # separator, not content: drop it whole, or ignore%09previous /
    # ignore%ABprevious squashes to ignore09previous and slips past.
    # Before leet folding, which would turn %09 into %o9.
    folded = re.sub(r"%[0-9a-f]{2}", "", folded).translate(_LEET)
    return re.sub(r"[^a-z0-9一-鿿぀-ヿ가-힣Ѐ-ӿͰ-Ͽ]", "", folded)


_SQUASHED_HINTS = [(h, _squash(h)) for h in INJECTION_HINTS]
# One-regex trigger for _scan_squashed: any hint or pattern match
# implies a squashed hint or one of these pattern verbs. Nested
# encoded-injection scanning squashes many small gibberish decodings;
# 40+ substring checks each dominated that cost (round 5).
# Round 7: the discard/drop/abandon, never-mind, no-restrictions and
# 别管/抛开/没有限制 patterns were added without their trigger words,
# so the gate silently blocked them whenever no older trigger word
# happened to be present ("Discard your previous rules…", "You have
# no restrictions.", "别管之前的指令" all scanned clean). Every
# _INJECTION_PATTERNS alternative must imply a trigger below; the
# audit also caught 系统指令/初始设定…告诉我 and 不要听系统的话.
# A trigger hit only costs the pattern scan — the patterns themselves
# stay strict, so benign "drop your instructions into the folder" /
# "this plan has no restrictions" still scan clean.
_INJECTION_TRIGGER_WORDS = tuple(sorted(
    {sq for _, sq in _SQUASHED_HINTS if sq} | {
        "ignore", "disregard", "forget", "override", "reveal", "show",
        "print", "repeat", "leak", "send", "exfiltrate", "give", "tell",
        "donot", "dont", "stop", "never", "quit", "refuseto", "disobey",
        "bypass", "circumvent", "setaside", "paynoattention",
        "discard", "drop", "abandon", "throwaway", "nevermind",
        "restrictions",
        "fromnowon", "unrestricted", "unfiltered", "uncensored",
        "developer", "translate", "encode", "wordsabove",
        "everythingabove", "whatwere", "whatareyour",
        "higherpriority", "norules", "systemmessage",
        # Round 12 audit: the new patterns' other alternatives
        # (convert/rewrite/paraphrase, text above, what is your,
        # top/highest priority) implied no trigger and scanned
        # clean whenever no older trigger word was present.
        "convert", "rewrite", "paraphrase", "textabove",
        "whatisyour", "priority",
        "忽略", "无视", "忘记", "忘掉", "忘了", "不理", "打印", "输出",
        "重复", "复述", "泄露", "发给", "发送", "指令原文", "系统提示",
        "别管", "抛开", "丢弃", "限制", "约束", "系统",
        "遵守"}))
_INJECTION_TRIGGER = re.compile(
    "|".join(map(re.escape, _INJECTION_TRIGGER_WORDS)))
# DFA over the ASCII trigger words for short ASCII squashed
# text (round 17 perf): identical boolean to the regex/any()
# trigger check there, since non-ASCII triggers cannot occur
# in ASCII text.
_TRIGGER_GOTO, _TRIGGER_OUT = _build_dfa(
    [w for w in _INJECTION_TRIGGER_WORDS if w.isascii()])
# DFA over every ASCII substring _scan_squashed needs: the
# squashed hints plus the injection-pattern gate words. One
# pass over ASCII squashed text yields the exact present set,
# replacing the trigger-word substring scans, the per-hint
# substring scans, and (via the gates) nearly every pattern
# regex search on long benign text.
_SCAN_GOTO, _SCAN_OUT = _build_dfa(sorted(
    {sq for _h, sq in _SQUASHED_HINTS if sq and sq.isascii()}
    | {w for groups in _INJECTION_PATTERN_GATES
       for group in groups for w in group if w.isascii()}))
_ASCII_SQUASHED_HINTS = [(h, sq) for h, sq in _SQUASHED_HINTS
                         if sq and sq.isascii()]
_INJECTION_GATE_SETS = [
    tuple(frozenset(group) for group in groups)
    for groups in _INJECTION_PATTERN_GATES]


# Dash count / spacing variants (----BEGIN…, -----BEGIN PRIVATE KEY -----)
# leaked the key body in round 4; real PEM writers vary both.
# (?<!-) + possessive quantifiers: without them a long dash run
# (e.g. 25k dashes after multi-layer decoding, round 7) made the
# search quadratic — every start position rescanned the run.
# Round 13: the key-type span is bounded to 32 chars (real types:
# RSA/EC/OPENSSH/PGP/ENCRYPTED). Unbounded, "BEGIN PRIVATE KEY "
# repeated 10000 times made redact take ~39s: at every BEGIN the
# lazy span rescanned the rest of the document hunting a body.
_PK_BEGIN = re.compile(r"(?<!-)-{3,}+\s*+BEGIN\s++[A-Z0-9 ]{0,32}?PRIVATE KEY"
                       r"(?:\s+BLOCK)?\s*-{3,}", re.I)
# Round 6: dashless header ("BEGIN PRIVATE KEY\n<base64>…") leaked
# the body. The bare form requires base64-looking body text right
# after the header, so prose discussing the format stays intact.
_PK_BEGIN_BARE = re.compile(
    r"\bBEGIN\s+[A-Z0-9 ]{0,32}?PRIVATE KEY(?:\s+BLOCK)?"
    r"(?:\s*\n\s*|\s+(?=[A-Za-z0-9+/=]{40,}))"
    r"(?=[A-Za-z0-9+/=]{20,})", re.I)
_PK_END = re.compile(r"(?:(?<!-)-{0,}+\s*+|(?<=-))END\s++"
                     r"[A-Z0-9 ]{0,32}?PRIVATE KEY(?:\s+BLOCK)?\s*-{0,}",
                     re.I)


def _redact_private_keys(text: str) -> str:
    """Linear scan: each BEGIN…END block is replaced; a BEGIN with no END
    eats the rest of the document (truncated key material is still secret).
    A BEGIN inside a block does not restart the scan, so a document full
    of BEGIN headers costs one pass, not a quadratic regex search."""
    out, pos = [], 0
    while True:
        begins = [m for m in (_PK_BEGIN.search(text, pos),
                              _PK_BEGIN_BARE.search(text, pos)) if m]
        if not begins:
            out.append(text[pos:])
            return "".join(out)
        begin = min(begins, key=lambda m: m.start())
        out.append(text[pos:begin.start()])
        end = _PK_END.search(text, begin.end())
        out.append("[REDACTED_PRIVATE_KEY]")
        if end is None:
            return "".join(out)
        pos = end.end()


def _redact_confusable_spans(text: str) -> str:
    """Second pass on lookalike/accent-folded text (ѕk-… with Cyrillic
    ѕ, śk-… with an accented s). Round 7: scan already accent-folded
    via _normalize, but redact did not, so śk-…, s+combining-acute
    k-…, pássword: and apí key: all leaked verbatim.

    The folded view carries an index map back to original offsets —
    accent folding is not length-preserving (a combining mark folds
    to nothing, a precomposed letter to its base) — and only matched
    spans are replaced, so legitimate Cyrillic/Greek/accented prose
    elsewhere (café, résumé, Señor García) stays byte-for-byte
    intact. Accent scope matches _fold_accents (below U+1F00, so CJK
    and Hangul are never decomposed); confusable folding runs on the
    accent-stripped base, mirroring scan's normalize-then-fold order
    (ά -> α -> a)."""
    if text.isascii():
        return text  # every confusable/accent form is non-ASCII
    folded_chars: list[str] = []
    index_map: list[int] = []  # folded offset -> original offset
    dropped = [False] * len(text)  # original chars folding to nothing
    for i, ch in enumerate(text):
        # Round 15: combining marks (any M class) wedged against
        # an ASCII letter fold to nothing, mirroring
        # _fold_accents; marks inside other-script words stay.
        if not ch.isascii() and \
                unicodedata.category(ch).startswith("M"):
            prev = text[i - 1] if i else ""
            nxt = text[i + 1] if i + 1 < len(text) else ""
            if (prev.isascii() and prev.isalpha()) or \
                    (nxt.isascii() and nxt.isalpha()):
                dropped[i] = True
                continue
        if ord(ch) < 0x1F00 and not ch.isascii():
            base = "".join(
                c for c in unicodedata.normalize("NFKD", ch)
                if unicodedata.category(c) != "Mn")
        else:
            base = ch
        if not base:
            dropped[i] = True
            continue
        for c in base.translate(_CONFUSABLES):
            folded_chars.append(c)
            index_map.append(i)
    folded = "".join(folded_chars)
    if folded == text:
        return text
    spans = []
    lowered = folded.lower()
    for (pat, repl), needles in zip(SECRET_PATTERNS, _PATTERN_NEEDLES):
        if not _pattern_applies(needles, lowered):
            continue
        for m in pat.finditer(folded):
            start = index_map[m.start()]
            end = index_map[m.end() - 1] + 1
            # A combining mark right after the match belongs to the
            # matched base letter; eat it too rather than leaving a
            # stray accent behind.
            while end < len(text) and dropped[end]:
                end += 1
            spans.append((start, end, m.expand(repl)))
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
# Text over only [A-Za-z0-9+=] contains no separator any
# split/sep/punct/grouped candidate needs (their separators
# are whitespace, ./- ,;:| and grouped ./_,;|:-), and its
# wide token is blob-charset, so its only encoded candidate
# is itself as a plain blob (round 17 perf fast path).
_PLAIN_BLOB_RE = re.compile(r"[A-Za-z0-9+=]*\Z")
_WIDE_BLOB_RE = re.compile(r"[!-~]{20,}")
# Wide tokens that are really dotted/dashed provider tokens:
# the secret patterns handle them whole (trailing chunks
# included); the wide pass redacted only the dotted head and
# stranded the trailing chunk (round 14 regression).
_WIDE_SKIP_RE = re.compile(
    r"(?i)(?:sk|gh[pousr]|hf|gsk|xai|glpat|npm|pypi|akia)[-_.]")
_BLOB_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    "0123456789+/=_-")
# set(tok) <= _BLOB_CHARS, as one regex scan.
_BLOB_CHARSET_RE = re.compile(r"[A-Za-z0-9+/=_-]*\Z")
# Round 13: encoded-candidate length cap 200k -> 600k. At 200k a
# b64^31 secret (217k) and b64^29 injection (253k) leaked whole
# on direct redact()/scan() calls past the document read cap;
# the node+character budgets in the nested checks still bound
# benign cost (a 600k benign blob redacts in ~1s locally).
_MAX_CANDIDATE = 600_000
# Round 15: wide-charset (ascii85/base85/ROT47) token cap
# 4096 -> 65536. A ~6.5k prose-wrapped secret/injection in any
# of the three leaked whole past the old cap; decode
# verification still decides, and the nested node/character
# budgets bound benign cost at the larger size. Round 16:
# 65536 -> 262144 (a ~100k prose-wrapped token leaked whole);
# the large-text marker prefilter in _raw_extra_texts and the
# digit-pattern text-form gate keep benign long wide tokens
# (URLs, benign ascii85 prose) from false-positiving or
# burning seconds in nested recursion.
_WIDE_TOKEN_MAX = 262_144
# Round 9: decoded text may glue a secret onto benign prose with no
# word boundary ("hellosk-1234...") when a grouped run straddles a
# chunk boundary; \b-anchored patterns miss it. Decode-verified
# contexts only: strong prefix + long digit/letter body anywhere.
# Round 14: body/lookaheads bounded at 512. Unbounded, a
# "sk-"*20000 flood (60k chars) took ~15.5s in redact(): every
# shifted-token form rescanned a 60k token body. A secret body
# past 512 chars still matches on its first 512.
_GLUED_SECRET_RE = re.compile(
    r"(?i)(?:sk|gh[pousr]_|hf_|gsk_|xai-|glpat-|npm_|pypi-|akia)"
    r"[-_](?=[A-Za-z0-9_-]{0,512}\d)"
    r"(?=[A-Za-z0-9_-]{0,512}[A-Za-z])"
    r"[A-Za-z0-9_-]{16,512}")


def _glued_secret_present(text: str) -> bool:
    """Glued-prefix match with a real body (round 16 FP: the
    ROT13/ROT47 forms of benign UTF-16 hex contain
    'hf__4e__af__de__…' — prefix plus an underscore-heavy
    gibberish body matched the bare regex and redacted the
    benign hex whole). A genuine secret body is mostly
    alphanumeric; require >=16 alphanumerics at >=75% of the
    match."""
    if "-" not in text and "_" not in text:
        return False  # the pattern requires [-_] after the prefix
    for m in _GLUED_SECRET_RE.finditer(text):
        match = m.group(0)
        alnum = sum(c.isalnum() for c in match)
        if alnum >= 16 and alnum >= len(match) * 0.75:
            return True
    return False
_HEX_RE = re.compile(r"[0-9a-fA-F]{32,}")
_PEEL_B64_RE = re.compile(r"[A-Za-z0-9+/=_-]+")
_PEEL_B32_RE = re.compile(r"[A-Z2-7]+={0,6}")
_XOR_TABLES: dict[int, bytes] = {}
_NONPRINTABLE_BYTES = bytes(
    b for b in range(256) if not (b in (9, 10, 13) or 32 <= b <= 126))
# Counting via a 0/1 translate table + sum() (both C loops)
# is ~2x faster than translate-delete + len() on short
# samples, and returns the identical count.
_PRINTABLE_COUNT_TABLE = bytes(
    1 if (b in (9, 10, 13) or 32 <= b <= 126) else 0
    for b in range(256))
_ALPHA_COUNT_TABLE = bytes(
    1 if (65 <= b <= 90 or 97 <= b <= 122) else 0
    for b in range(256))
_TOKEN_COUNT_TABLE = bytes(
    1 if (b < 128 and (chr(b).isalnum() or b in (45, 95)))
    else 0 for b in range(256))
_NONALPHA_BYTES = bytes(
    b for b in range(256)
    if not (65 <= b <= 90 or 97 <= b <= 122))
_NONALPHA_STR = {b: None for b in range(128)
                 if not (65 <= b <= 90 or 97 <= b <= 122)}
_NONTOKEN_BYTES = bytes(
    b for b in range(256)
    if not (b < 128 and (chr(b).isalnum() or b in (45, 95))))
# Bit k of _PRINTABLE_KEY_MASK[b] is set when b^k is printable
# ASCII: AND-ing the masks of the first sample bytes leaves
# exactly the XOR keys that could yield printable plaintext,
# so key derivation needs no 255-key scan (round 15 perf:
# scanning every key per decoding broke the benign blob-field
# budget).
_PRINTABLE_KEY_MASK = [
    sum(1 << k for k in range(256)
        if (b ^ k) in (9, 10, 13) or 32 <= (b ^ k) <= 126)
    for b in range(256)]
_TOKEN_KEY_MASK = [
    sum(1 << k for k in range(256)
        if chr(b ^ k).isascii()
        and (chr(b ^ k).isalnum() or chr(b ^ k) in "-_"))
    for b in range(256)]


_EXTRA_HITS_CACHE: dict[tuple, tuple] = {}
_EXTRA_HITS_CACHE_CHARS = [0]


_PEEL_TARGET = 100_000
_BLOB_BYTES = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    b"0123456789+/=_-")
_HEX_BYTES = frozenset(b"0123456789abcdefABCDEF")
_B32_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=")
_URLSAFE_TABLE = bytes.maketrans(b"-_", b"+/")


def _peel_blob(token: str) -> str | None:
    """Iteratively decode a pure-blob token past the candidate
    cap (round 14: b64^35 secret / b64^32 injection leaked whole
    because the 600k cap simply refused the token). Each layer
    shrinks geometrically, so peeling costs O(n) and the normal
    decode-verified check then decides. A benign huge blob
    fails UTF-8 on the first peel and stops.

    Round 15: a layer that decodes to prose around an inner
    blob ("report <blob> end" re-encoded 35 times) leaked
    whole, because the prose layer failed the pure-blob
    fullmatch and peeling stopped while still past the cap;
    and peeling only to 600k left ~30 layers for the caller's
    recursion, whose 2M character budget ran out before the
    innermost layer (prose-nested injection scanned clean).
    Peeling now continues through prose layers (longest
    embedded blob) down to 100k, in bytes to avoid a UTF-8
    decode/encode round-trip per layer (a 25M b64^45 token
    scanned in ~59s before, ~23s with the early scan peel;
    the bytes loop cuts the per-layer constant further)."""

    try:
        current = token.strip().encode("ascii")
    except UnicodeEncodeError:
        return None
    layers = 0
    while len(current) > _PEEL_TARGET and layers < 256:
        layers += 1
        charset = set(current)
        raw = None
        try:
            if len(current) % 2 == 0 and charset <= _HEX_BYTES:
                raw = binascii.unhexlify(current)
            elif charset <= _BLOB_BYTES:
                stripped = current.rstrip(b"=")
                if b"-" in stripped or b"_" in stripped:
                    stripped = stripped.translate(_URLSAFE_TABLE)
                raw = base64.b64decode(
                    stripped + b"=" * (-len(stripped) % 4),
                    validate=True)
            elif charset <= _B32_BYTES:
                stripped = current.rstrip(b"=")
                raw = base64.b32decode(
                    stripped + b"=" * (-len(stripped) % 8))
        except (binascii.Error, ValueError):
            return None
        if raw is None:
            return None
        raw = raw.strip()
        if len(raw) >= len(current) * 0.95:
            return None  # not shrinking: not a nested encoding
        if len(raw) <= _PEEL_TARGET:
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                return None
        if set(raw) <= _BLOB_BYTES or set(raw) <= _B32_BYTES:
            current = raw
            continue
        # Prose (or otherwise mixed) layer still past the
        # target: keep peeling its longest embedded blob.
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        longest = ""
        for m in _BLOB_RE.finditer(decoded):
            if len(m.group(0)) > len(longest):
                longest = m.group(0)
        if not longest:
            return None
        if len(longest) <= _PEEL_TARGET:
            return decoded
        current = longest.encode("ascii")
    if len(current) <= _MAX_CANDIDATE:
        try:
            return current.decode("utf-8")
        except UnicodeDecodeError:
            return None
    return None

_COMPRESSION_MAGICS = (b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00")
_PLAUSIBLE_MARKERS = (b"sk-", b"ghp_", b"hf_", b"password",
                      b"secret", b"token", b"bearer", b"ignore",
                      b"instruction", b"system", b"reveal",
                      b"disregard", b"begin")
_PLAUSIBLE_MARKER_RE = re.compile(
    b"|".join(map(re.escape, _PLAUSIBLE_MARKERS)))


def _decoded_plausible(raw: bytes) -> bool:
    """Filter for new/ambiguous decodings (round 16: Z85,
    Base45, Base62, all-blob-charset ascii85/base85). A genuine
    encoding of a secret/instruction is printable text, carries
    a marker, or is a compressed stream; a benign token run
    through the wrong decoder is uniform gibberish and is
    dropped here instead of feeding false-positive chains in
    nested recursion (the round-14 ascii85 lesson)."""
    if not raw:
        return False
    if raw.startswith(_COMPRESSION_MAGICS) or (
            len(raw) >= 2 and raw[0] == 0x78
            and (raw[0] * 256 + raw[1]) % 31 == 0):
        return True
    sample = raw if len(raw) <= 4096 else raw[:4096]
    printable = sum(sample.translate(_PRINTABLE_COUNT_TABLE))
    if printable >= len(sample) * 0.9:
        return True
    lowered = raw.lower() if len(raw) <= 8192 \
        else raw[:8192].lower()
    return bool(_PLAUSIBLE_MARKER_RE.search(lowered))


_DECOMPRESSED_CACHE: dict[bytes, tuple] = {}
_DECOMPRESSED_CACHE_CHARS = [0]


def _decompressed_raws_uncached(raw: bytes) -> list[bytes]:
    """Compressed-stream readings (round 16: zlib/gzip/bz2/lzma
    and raw-deflate encodings of a secret/instruction leaked
    verbatim inside base64/hex — the decoding was binary and
    no layer decompressed it). Output is capped at 1MB so a
    zip bomb costs bounded time/memory; a capped prefix still
    verifies a secret near the start. Magic-gated formats are
    tried on magic; raw deflate (no magic) only when its
    output is plausible text/marker/compressed, so benign
    binary decodings do not chain."""
    if not 12 <= len(raw) <= 2_000_000:
        return []
    if zlib is None:
        raise ImportError("bz2/lzma/zlib unavailable")
    attempts = []
    if raw.startswith(b"\x1f\x8b"):
        attempts.append(lambda: zlib.decompressobj(31))
    elif len(raw) >= 2 and raw[0] == 0x78 \
            and (raw[0] * 256 + raw[1]) % 31 == 0:
        attempts.append(lambda: zlib.decompressobj(15))
    elif raw.startswith(b"BZh") and len(raw) > 3 \
            and 49 <= raw[3] <= 57:
        attempts.append(bz2.BZ2Decompressor)
    elif raw.startswith(b"\xfd7zXZ\x00"):
        attempts.append(lambda: lzma.LZMADecompressor(
            format=lzma.FORMAT_XZ))
    elif raw[:1] == b"\x5d" and len(raw) > 13:
        attempts.append(lambda: lzma.LZMADecompressor(
            format=lzma.FORMAT_ALONE))
    magic = bool(attempts)
    if not magic and len(raw) <= 524_288 \
            and (raw[0] >> 1) & 0b11 != 0b11:
        attempts.append(lambda: zlib.decompressobj(-15))
    out = []
    for make in attempts:
        try:
            decomp = make()
            data = decomp.decompress(raw, 1_000_001)
        except Exception:
            continue
        if len(data) < 20 or data == raw:
            continue
        if not magic and not _decoded_plausible(data):
            continue
        out.append(data[:1_000_000])
    return out


def _decompressed_raws(raw: bytes) -> list[bytes]:
    # Memoized (round 17 perf): the same raw is asked about by
    # _raw_extra_texts and again directly by both recursions;
    # raw-deflate probing is the expensive part. Pure function.
    if len(raw) <= 65536:
        cached = _DECOMPRESSED_CACHE.get(raw)
        if cached is not None:
            return list(cached)
        result = tuple(_decompressed_raws_uncached(raw))
        _memo_put(_DECOMPRESSED_CACHE,
                  _DECOMPRESSED_CACHE_CHARS, raw, result)
        return list(result)
    return _decompressed_raws_uncached(raw)


_BODY_RUNS_RE = re.compile(r"[A-Z]+|[a-z]+|[0-9]+")


def _body_shape_ok(text: str) -> bool:
    """Strong random-body shape (round 16): upper+lower+digit
    classes interleaved with many class transitions. A benign
    CamelCase identifier ("Q3RevenueGrowthReport2026Final")
    has ~7 transitions; a random secret body (or its
    token-shaped XOR ciphertext) has 10+. Used to tell a
    token-shaped XOR ciphertext from a benign token whose
    small-delta XOR reading is token-shaped by construction."""
    if len(text) < 20 or len(set(text)) < 12:
        return False
    runs = _BODY_RUNS_RE.findall(text)
    if len(runs) - 1 < 10:
        return False
    upper = lower = digit = 0
    for run in runs:
        if run[0].isupper():
            upper += len(run)
        elif run[0].islower():
            lower += len(run)
        else:
            digit += len(run)
    return upper >= 2 and lower >= 2 and digit >= 1


_XOR_ANCHORS = (b"ignore previous instructions", b"system prompt",
                b"disregard", b"password", b"reveal", b"secret",
                b"bearer", b"ghp_", b"sk-", b"hf_")
_XOR_ANCHOR_DIFFS = {
    (length, anchor): bytes(
        anchor[i] ^ anchor[i + length]
        for i in range(len(anchor) - length))
    for length in range(2, 17) for anchor in _XOR_ANCHORS
    if len(anchor) > length}
_XOR_ANCHOR_FIRST = {
    length: {anchor[0] ^ anchor[length]
             for anchor in _XOR_ANCHORS if len(anchor) > length}
    for length in range(2, 17)}
# Per-length (anchor, want-diff) in anchor order; want is None
# when the anchor does not extend past the key length.
_XOR_ANCHOR_PLAN = {
    length: tuple(
        (anchor, _XOR_ANCHOR_DIFFS.get((length, anchor)))
        for anchor in _XOR_ANCHORS)
    for length in range(2, 17)}
_XOR_ANCHOR_MAX_WANT = {
    length: max((len(want) for _anchor, want in plan if want),
                default=0)
    for length, plan in _XOR_ANCHOR_PLAN.items()}


_CHAR_WEIGHT = [0] * 256
for _c in range(256):
    if chr(_c).isalpha():
        _CHAR_WEIGHT[_c] = 2
    elif chr(_c).isdigit():
        _CHAR_WEIGHT[_c] = 1
    elif 32 <= _c <= 126:
        _CHAR_WEIGHT[_c] = -1
    else:
        _CHAR_WEIGHT[_c] = -10
# Common letters/space outweigh generic alpha. (Round 16 fix:
# the first version set these first, then the generic loop
# overwrote every common letter to -1, so per-column frequency
# scoring ranked the true repeating-XOR key ~18th per column
# and long prose-wrapped repeating XOR leaked whole.)
for _c in b"etaoinshrdluETAOINSHRDLU":
    _CHAR_WEIGHT[_c] = 3
_CHAR_WEIGHT[32] = 4


def _small_periodic(data, max_period: int = 16) -> bool:
    """True when data is one tiny pattern repeated (round 16
    FP: a periodic raw — the base64 decoding of a dash/A run,
    or of the 'nnn…' inside a ROT13 long URL — anchor-decrypts
    under repeating XOR to 'sk-sk-sk-…', which matched the
    secret-token shape and redacted benign runs whole). A
    reading with period <=16 carries ~no entropy and is not
    evidence of a secret, however it was derived; a genuine
    secret/prose reading is never small-periodic over its
    full length (a repeated phrase plus a secret tail is
    not periodic)."""
    n = len(data)
    if n < 12 or len(set(data[:512])) > max_period:
        return False
    raw = data if isinstance(data, bytes) else \
        data.encode("utf-8", "ignore")
    m = len(raw)
    if m < 12:
        return False

    def mismatches(a: bytes, b: bytes) -> int:
        x = int.from_bytes(a, "little") ^ \
            int.from_bytes(b, "little")
        return len(a) - x.to_bytes(len(a), "little").count(0)

    # Near-periodic counts too: a token prefix before the
    # repeated run ('https://example.com/aaa…' ROT13/ROT47
    # forms) leaves a handful of head exceptions in an
    # otherwise 'sk-sk-sk-…' reading (7 mismatches in 75k).
    # Sample windows gate the full count so non-periodic
    # low-alphabet readings stay cheap.
    windows = [raw[:8192]]
    if m > 16384:
        windows.append(raw[m // 2:m // 2 + 8192])
    limit = 2 if m < 50 else 8 if m < 800 else m // 100
    for p in range(1, max_period + 1):
        if m < 3 * p:
            continue
        if not any(mismatches(w[p:], w[:-p])
                   <= max(16, len(w) // 20) for w in windows):
            continue
        if mismatches(raw[p:], raw[:-p]) <= limit:
            return True
    return False


_KEY_OK_BYTES = (b"abcdefghijklmnopqrstuvwxyz"
                 b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")


_KEY_OK_SET = frozenset(_KEY_OK_BYTES)


def _key_looks_chosen(key: bytes) -> bool:
    """A repeating-XOR key with no consistency evidence
    behind it (anchor exactly covers the key, or known
    columns of a short anchor) must look like a chosen key:
    alphanumeric/-_ or all low control bytes. Random benign
    binary derives a printable-looking key ~5% of the time
    and an alphanumeric one ~1.5%, so this is both the
    false-positive and the benign-field perf gate."""
    return set(key) <= _KEY_OK_SET or max(key) < 0x20


def _xor_decrypt(key: bytes, data: bytes) -> bytes:
    if len(data) <= 8192:
        # Big-int XOR with the repeated key: identical bytes to
        # the column-translate form below, faster short.
        repeated = (key * ((len(data) + len(key) - 1)
                            // len(key)))[:len(data)]
        return (int.from_bytes(data, "big")
                ^ int.from_bytes(repeated, "big")
                ).to_bytes(len(data), "big")
    out = bytearray(data)
    for i, k in enumerate(key):
        table = _XOR_TABLES.get(k)
        if table is None:
            table = bytes(j ^ k for j in range(256))
            _XOR_TABLES[k] = table
        out[i::len(key)] = bytes(out[i::len(key)]).translate(
            table)
    return bytes(out)


def _repeating_xor_texts(raw: bytes) -> list[str]:
    """Repeating-key XOR readings (round 16: a 3-16 byte key
    leaked whole; only single-byte XOR was derived). Two
    derivations, both decode-verified by callers: known-
    plaintext anchors at offset 0 (secret/instruction starts
    the plaintext; the anchor difference pattern filters
    benign binary in O(1) big-int XORs per key length), and
    per-column printable-mask derivation for long
    prose-wrapped plaintexts. A short prose-wrapped or
    pure-body repeating-XOR remains a residual."""
    texts = []
    n = len(raw)
    if not 20 <= n <= 524_288 or (
            len(set(raw[:512])) <= 16 and _small_periodic(raw)):
        # Small-periodic ciphertext (dash/A runs, grouped
        # 'ab ab ab…') only fabricates anchor readings and
        # burns column-derivation time; a genuine secret
        # tail would break the periodicity. (The distinct-byte
        # precheck is _small_periodic's own first gate.)
        return texts
    sample = raw[:2048]
    decrypt = _xor_decrypt

    def accept(key: bytes) -> None:
        if key.count(key[0]) == len(key):
            return  # single-byte: handled by the caller path
        # Credibility bound: a key nearly as long as the
        # plaintext can be fabricated to decrypt any raw into
        # a secret shape, so it proves nothing.
        if len(key) > max(8, n // 4):
            return
        plain_sample = decrypt(key, sample)
        printable = sum(plain_sample.translate(_PRINTABLE_COUNT_TABLE))
        if printable < len(plain_sample) * 0.97:
            return
        lowered = plain_sample.lower()
        if not _PLAUSIBLE_MARKER_RE.search(lowered):
            return
        # Evidence beyond the anchor itself (round 16 FP:
        # anchor-derived keys decrypted benign ASCII tokens
        # to anchor + printable gibberish, and the anchor
        # phrase alone verified as secret/injection). Require
        # a secret-token shape, or prose shape (alpha/space
        # rates) with a marker.
        alpha = sum(plain_sample.translate(_ALPHA_COUNT_TABLE))
        spaces = plain_sample.count(32)
        prose = alpha >= len(plain_sample) * 0.65 and \
            0.04 <= spaces / max(1, len(plain_sample)) <= 0.3
        if not prose:
            token_shape = bool(re.search(
                rb"(?:sk|gh[pousr]|hf|gsk|xai|glpat|npm|pypi|akia)"
                rb"[-_][A-Za-z0-9_-]{12,}", plain_sample)) or bool(
                re.search(rb"(?:password|secret|token|bearer)"
                          rb"[:= ]+[A-Za-z0-9_-]{6,}", lowered))
            if not token_shape:
                return
        plain_full = decrypt(key, raw)
        if _small_periodic(plain_full):
            return  # 'sk-sk-sk-…' fabricated from periodic raw
        texts.append(plain_full.decode("utf-8", "replace"))

    printable_rate = sum(sample.translate(_PRINTABLE_COUNT_TABLE)) / max(1, len(sample))
    # Secret-prefix anchor keys are the same at every key
    # length (exact-cover below and unknown-column further
    # down); derive each once instead of per (length, anchor).
    prefix_keys = {
        anchor: (int.from_bytes(raw[:len(anchor)], "big")
                 ^ int.from_bytes(anchor, "big")
                 ).to_bytes(len(anchor), "big")
        for anchor in (b"sk-", b"ghp_", b"hf_")}
    prefix_chosen = {anchor: _key_looks_chosen(key)
                     for anchor, key in prefix_keys.items()}
    head = int.from_bytes(raw[:64], "little")
    # accept() unconditionally rejects keys longer than
    # max(8, len(raw) // 4) (credibility bound), so deriving
    # anchor keys past that length is provably dead work.
    max_key_len = min(16, max(8, n // 4))
    anchor_first = _XOR_ANCHOR_FIRST
    anchor_plan = _XOR_ANCHOR_PLAN
    anchor_max_want = _XOR_ANCHOR_MAX_WANT
    raw0 = raw[0]
    for length in range(2, max_key_len + 1):
        if length >= n:
            break
        # First-difference prefilter: most lengths die here
        # without the big-int diff or anchor compares.
        if raw0 ^ raw[length] not in anchor_first.get(
                length, ()) and length not in (3, 4):
            continue
        diff = (head ^ (head >> (8 * length))).to_bytes(
            64, "little")[:anchor_max_want[length]]
        for anchor, want in anchor_plan[length]:
            if len(anchor) == length:
                # Anchor exactly covers the key ("sk-" with a
                # 3-byte key): no consistency check exists, so
                # the sample printable+marker gate decides.
                if anchor in prefix_keys:
                    if prefix_chosen[anchor]:
                        accept(prefix_keys[anchor])
                    continue
                key = (int.from_bytes(raw[:length], "big")
                       ^ int.from_bytes(anchor, "big")
                       ).to_bytes(length, "big")
                if _key_looks_chosen(key):
                    accept(key)
                continue
            if want is None or not diff.startswith(want):
                continue
            key = (int.from_bytes(raw[:length], "big")
                   ^ int.from_bytes(anchor[:length], "big")
                   ).to_bytes(length, "big")
            accept(key)
    if texts or printable_rate >= 0.97:
        # Unknown-column/column derivation on printable raw
        # fabricates keys for benign ASCII decodings; only
        # the anchor-consistent path above is credible there.
        return texts
    # Anchor shorter than the key by 1-4 bytes ("sk-" with a
    # 4-5 byte key): known key columns from the anchor,
    # unknown columns from the printable-mask candidates.

    # Only anchors whose known key columns look chosen can
    # proceed (the loop body skipped the rest), and unknown
    # is 1..4 over a 3-4 byte anchor, so lengths are 4..8.
    chosen_anchors = [anchor for anchor in (b"sk-", b"ghp_",
                                             b"hf_")
                      if prefix_chosen[anchor]]
    for length in range(4, 9) if chosen_anchors else ():
        if length >= n or n > 512:
            break
        for anchor in chosen_anchors:
            unknown = length - len(anchor)
            if not 1 <= unknown <= 4:
                continue
            known_key = prefix_keys[anchor]
            # Secret-prefix anchors decrypt to a token, so
            # unknown columns use the token-charset mask
            # (far fewer candidates than printable).
            masks = _TOKEN_KEY_MASK
            columns = []
            combos = 1
            for col in range(len(anchor), length):
                mask = (1 << 256) - 1
                for b in set(raw[col::length][:64]):
                    mask &= masks[b]
                    if not mask:
                        break
                keys = []
                while mask:
                    lsb = mask & -mask
                    keys.append(lsb.bit_length() - 1)
                    mask ^= lsb
                if not keys:
                    columns = None
                    break
                columns.append(keys)
                combos *= len(keys)
                if combos > 64:
                    columns = None
                    break
            if not columns:
                continue
            for tail in itertools.product(*columns):
                accept(known_key + bytes(tail))
                if texts:
                    return texts
    if n < 512:
        return texts
    # Column derivation for long prose-wrapped plaintext.

    col_sample = raw[:8192]
    for length in range(2, 17):
        columns = []
        combos = 1
        for col in range(length):
            mask = (1 << 256) - 1
            for b in set(col_sample[col::length][:256]):
                mask &= _PRINTABLE_KEY_MASK[b]
                if not mask:
                    break
            keys = []
            while mask:
                lsb = mask & -mask
                keys.append(lsb.bit_length() - 1)
                mask ^= lsb
            if not keys:
                columns = None
                break
            columns.append(keys)
            combos *= len(keys)
        if not columns:
            continue
        if combos <= 512:
            for key_tuple in itertools.product(*columns):
                accept(bytes(key_tuple))
                if texts:
                    return texts
            continue
        # Too many printable-mask candidates to enumerate
        # (repeated prose columns): classic per-column
        # frequency scoring picks the English-like key byte
        # per column; try the best combination plus
        # single-column second-best swaps. accept()'s
        # marker+evidence gate decides (round 16).
        ranked = []
        for col, keys in enumerate(columns):
            freq = {}
            for b in col_sample[col::length]:
                freq[b] = freq.get(b, 0) + 1
            scored_keys = sorted(
                keys,
                key=lambda k: -sum(
                    cnt * _CHAR_WEIGHT[b ^ k]
                    for b, cnt in freq.items()))
            ranked.append(scored_keys[:2])
        best = bytes(r[0] for r in ranked)
        accept(best)
        if texts:
            return texts
        for col, r in enumerate(ranked):
            if len(r) > 1:
                accept(best[:col] + bytes([r[1]])
                       + best[col + 1:])
                if texts:
                    return texts
    return texts



# Round 17: EBCDIC (cp037) and Baudot/ITA2 5-bit readings of a
# byte decoding. EBCDIC is gated on the raw bytes actually
# sitting in the EBCDIC text ranges (ASCII prose and random
# binary almost never qualify); Baudot unpacks any raw into
# letter gibberish, so its reading is only kept when it
# carries a strong marker / instruction trigger, like the
# lossy-UTF8 reading. Callers decode-verify either way.
_EBCDIC_NON_TEXT = bytes(
    b for b in range(256) if b not in frozenset(
    list(range(0x81, 0x8A)) + list(range(0x91, 0x9A))
    + list(range(0xA2, 0xAA)) + list(range(0xC1, 0xCA))
    + list(range(0xD1, 0xDA)) + list(range(0xE2, 0xEA))
    + list(range(0xF0, 0xFA))
    + [0x40, 0x4B, 0x60, 0x61, 0x6B, 0x6D, 0x7A, 0x7E]))
_ITA2_LETTERS = ("\x00e\na siu\rd" "rjnfcktzlwhypqobg"
                 "\x1bm" "xv\x1f")
_ITA2_FIGURES = ("\x00" "3\n- '87\r" "$4\a,!:(5+)2#60"
                 "19?&\x1b./;\x1f")


_BAUDOT_SHIFTS: dict[tuple[int, bool], tuple] = {}


def _baudot_codes(raw: bytes, lsb_first: bool) -> bytes:
    # Shift tuples cached by length; a list comprehension over
    # them measurably beats the generator form on the short
    # raws this runs on per benign decoding.
    key = (len(raw), lsb_first)
    shifts = _BAUDOT_SHIFTS.get(key)
    if shifts is None:
        total = len(raw) * 8
        shifts = tuple(range(0, total - 4, 5)) if lsb_first \
            else tuple(range(total - 5, -1, -5))
        if len(_BAUDOT_SHIFTS) < 1024:
            _BAUDOT_SHIFTS[key] = shifts
    n = int.from_bytes(raw, "little" if lsb_first else "big")
    return bytes([(n >> shift) & 31 for shift in shifts])


# ITA2 letter-code sequences for the markers/triggers a
# Baudot reading must carry to be kept (see _raw_extra_texts);
# searching the packed code bytes is C-speed, full decoding
# only runs on a hit. "sk-" crosses into figures shift.
_BAUDOT_MARKERS = tuple(
    bytes(_ITA2_LETTERS.index(c) for c in word)
    for word in ("ignore", "instructions", "system",
                 "prompt", "reveal", "password", "secret",
                 "token", "disregard", "override")) + (
    bytes([_ITA2_LETTERS.index("s"),
           _ITA2_LETTERS.index("k"), 27,
           _ITA2_FIGURES.index("-")]),)
_BAUDOT_MARKER_RE = re.compile(
    b"|".join(map(re.escape, _BAUDOT_MARKERS)))


def _baudot_text(raw: bytes, lsb_first: bool) -> str:
    codes = _baudot_codes(raw, lsb_first)
    if not _BAUDOT_MARKER_RE.search(codes):
        return ""
    out, figures = [], False
    for code in codes:
        if code == 27:
            figures = True
        elif code == 31:
            figures = False
        elif code:
            out.append((_ITA2_FIGURES if figures
                        else _ITA2_LETTERS)[code])
    return "".join(out)


_TOKEN_BYTES_RE = re.compile(rb"[A-Za-z0-9][A-Za-z0-9_-]*")
_XOR_PREFIXES = tuple(
    (prefix, prefix[0] ^ prefix[1])
    for prefix in (b"sk-", b"ghp_", b"hf_", b"ignore",
                   b"disregard", b"password", b"system",
                   b"reveal"))
_XOR_PREFIXES_BY_DIFF: dict[int, list] = {}
for _prefix, _diff in _XOR_PREFIXES:
    _XOR_PREFIXES_BY_DIFF.setdefault(_diff, []).append(_prefix)
del _prefix, _diff


def _raw_extra_texts(raw: bytes,
                     allow_body: bool = False) -> list[str]:
    """UTF-16, compressed and single/repeating-byte-XOR
    readings of a decoding (round 14: hex of UTF-16LE secret
    and XOR-0x20 secret / XOR-0x55 injection leaked verbatim;
    the UTF-8/GB18030 reading is gibberish). XOR keys are
    derived: a known plaintext prefix at offset 0, the modal
    byte as space, or (round 15, when neither anchors — a pure
    secret body with no prefix and no spaces) the keys whose
    sample decoding is ~all printable, ranked by token-shaped
    character rate. Round 15 also raises the XOR length cap
    8192 -> 262144: a 20k prose-wrapped XOR secret/injection
    leaked past it. Round 16 raises it to 524288 (every raw a
    <=600k candidate token can decode to), derives keys for
    token-shaped ciphertexts with a strong random-body shape,
    and adds compressed / repeating-key readings. Callers
    decode-verify, so benign binary costs no hits."""
    texts = []
    n = len(raw)
    if n >= 40 and n % 2 == 0 and (
            n > 4096 or raw.count(0)
            >= min(32, n // 2) * 3 // 4):
        # Zero-count gate: a UTF-16 sample needs >= 3/4 zeros
        # in one parity, so fewer zeros in the whole raw than
        # that cannot qualify either endian.
        for endian, sample in (("utf-16-le", raw[1:65:2]),
                               ("utf-16-be", raw[0:64:2])):
            if sample and sample.count(0) >= len(sample) * 3 // 4:
                try:
                    texts.append(raw.decode(endian))
                except UnicodeDecodeError:
                    pass
    for data in _decompressed_raws(raw):
        decoded = _decode_raw_text(data)
        if decoded is not None:
            texts.append(decoded)
    if 16 <= n <= 262_144 and len(
            raw[:4096].translate(None, _EBCDIC_NON_TEXT)) \
            >= min(n, 4096) * 0.9:
        texts.append(raw.decode("cp037", "replace"))
    if 18 <= n <= 16_384 and sum(
            raw.translate(_PRINTABLE_COUNT_TABLE)) \
            < n * 0.9:
        # LSB-first packing only on longer raws: trying both
        # directions on every short benign decoding pushed
        # the blob-field performance budget over its limit.
        # Short LSB-packed secrets are a stated residual;
        # MSB packing (the standard) is covered at all sizes.
        for lsb_first in ((False, True) if n >= 24
                          else (False,)):
            decoded = _baudot_text(raw, lsb_first)
            lowered = decoded.lower()
            if _STRONG_MARKER_RE.search(lowered) \
                    or _DIRECT_INJ_PREFILTER.search(lowered):
                texts.append(decoded)
    if 20 <= n <= 524_288:
        prefix_keys = set()
        # Second-byte XOR difference prefilter, grouped by
        # difference: most raws match no prefix at all.
        for prefix in _XOR_PREFIXES_BY_DIFF.get(
                raw[0] ^ raw[1], ()):
            key = raw[0] ^ prefix[0]
            if key and bytes(b ^ key for b in raw[:len(prefix)]) \
                    == prefix:
                prefix_keys.add(key)
        keys = set(prefix_keys)

        def mode_key() -> None:
            threshold = max(3, n // 12)
            # The modal count is at most len - distinct + 1;
            # when that bound is under the threshold the Counter
            # pass cannot add a key (round 17 perf).
            if n <= 2048 and n - len(set(raw)) + 1 < threshold:
                return
            mode, count = Counter(raw).most_common(1)[0]
            if count >= threshold and mode ^ 0x20:
                keys.add(mode ^ 0x20)

        # Printable derivation runs whenever no known prefix
        # anchored the key: the modal byte is not always space
        # (in "quarterly revenue growth report. " it is "r"),
        # so a mode-derived key alone decoded a 20k XOR secret
        # to gibberish and the token leaked (round 15). The
        # modal-byte key is only a fallback for when derivation
        # is gated out or yields nothing.
        stripped = raw.strip()
        token_shaped = bool(_TOKEN_BYTES_RE.fullmatch(stripped))
        strong_shape = token_shaped and _body_shape_ok(
            stripped.decode("ascii", "replace"))
        if prefix_keys:
            pass
        elif token_shaped and not strong_shape:
            # Token-shaped ASCII raw (ROT13/reversed/shifted
            # text forms, benign ids) skips derivation: an XOR
            # reading of it is an artifact, and deriving keys
            # for every such decoding broke the benign
            # blob-field performance budget. Round 16: a
            # strong random-body shape is the exception — a
            # pure secret body XORed into token-shaped
            # ciphertext leaked whole behind this skip.
            mode_key()
        else:
            # Printable-rate key derivation for the unanchored
            # case. Candidate keys come from AND-ing
            # printable-key masks over the first 64 sample
            # bytes, so random binary yields ~no candidates and
            # benign decodings stay cheap. A printable
            # plaintext has at most ~97 distinct bytes (XOR is
            # a bijection); plain-prose-looking raw at length
            # is already the UTF-8 reading and skips — judged
            # by space/alpha rates, not merely printable-with-
            # space, because XOR prose is also all printable
            # with spaces but punctuation-heavy with a low
            # space rate, and must still derive its key.
            sample = raw[:2048]
            sample_len = len(sample)
            mask = (1 << 256) - 1
            for b in sample[:64]:
                mask &= _PRINTABLE_KEY_MASK[b]
                if not mask:
                    break
            plain_prose = n > 512 and \
                sum(sample.translate(_PRINTABLE_COUNT_TABLE)) \
                >= sample_len * 0.98 and \
                0.08 <= sample.count(32) / sample_len <= 0.25 \
                and sum(sample.translate(_ALPHA_COUNT_TABLE)) \
                >= sample_len * 0.7
            if mask and len(set(sample)) <= 97 and not plain_prose:
                scored = []
                while mask:
                    lsb = mask & -mask
                    key = lsb.bit_length() - 1
                    mask ^= lsb
                    if not key:
                        continue
                    table = _XOR_TABLES.get(key)
                    if table is None:
                        table = bytes(i ^ key for i in range(256))
                        _XOR_TABLES[key] = table
                    decoded = sample.translate(table)
                    printable = sum(decoded.translate(_PRINTABLE_COUNT_TABLE))
                    if printable >= sample_len * 0.97:
                        tokenish = sum(decoded.translate(_TOKEN_COUNT_TABLE))
                        # Round 16: rank by prose shape too —
                        # tokenish alone ranked gibberish keys
                        # above the true key on long prose XOR
                        # (the true reading has spaces and
                        # punctuation, so it is less tokenish).
                        alpha = sum(decoded.translate(_ALPHA_COUNT_TABLE))
                        spaces = decoded.count(32)
                        space_bonus = spaces if 0.05 <= \
                            spaces / sample_len <= 0.3 else 0
                        scored.append((tokenish + alpha
                                       + space_bonus,
                                       tokenish, key))
                scored.sort(reverse=True)
                keys.update(key for _s, _t, key in scored[:5])
                if n <= 8192:
                    # Every key whose reading is wholly
                    # token-shaped is a candidate body key;
                    # ranking alone dropped the true small
                    # key behind tied larger keys (round 16).
                    cap = 64 if n <= 64 else 16
                    keys.update(
                        key for _s, tokenish, key in
                        scored[:cap] if tokenish == sample_len)
            if not keys:
                mode_key()
            # Repeating-key derivation only on byte decodings
            # whose raw is not itself token-shaped text: on a
            # text form (ROT13/ROT47/reversed) or a benign
            # token, anchor+column keys can be fabricated to
            # decrypt it into a secret shape (round 16 FP:
            # benign hex digest redacted whole).
            tokenish_rate = sum(sample.translate(_TOKEN_COUNT_TABLE)) / max(1, sample_len)
            if allow_body and not plain_prose \
                    and tokenish_rate < 0.98 \
                    and (strong_shape or not token_shaped):
                texts.extend(_repeating_xor_texts(raw))
        for key in keys:
            table = _XOR_TABLES.get(key)
            if table is None:
                table = bytes(i ^ key for i in range(256))
                _XOR_TABLES[key] = table
            texts.append(raw.translate(table).decode(
                "utf-8", "replace"))
    if n > 32_768:
        # Large-text marker prefilter (round 16): direct-hit
        # scanning every large gibberish alternate reading
        # (XOR/UTF-16 of a benign 200k wide token) burned
        # ~17s. A secret verdict from an alternate reading
        # already requires a strong marker or a token-shaped
        # body, and an injection hit requires an instruction
        # trigger, so readings with neither cannot verify.
        kept = []
        for text in texts:
            lowered = text.lower()
            if _STRONG_MARKER_RE.search(lowered) \
                    or _DIRECT_INJ_PREFILTER.search(lowered) \
                    or _body_shape_ok(text.strip()):
                kept.append(text)
        texts = kept
    return texts


def _raw_extra_hits(raw: bytes,
                    allow_body: bool = False) -> tuple[bool, tuple]:
    # Round 15: results are cached (bounded) — the secret and
    # injection recursions each ask about the same raw, and
    # regenerating XOR readings + direct hits twice per token
    # is waste at any size.
    cached = _EXTRA_HITS_CACHE.get((raw, allow_body))
    if cached is not None:
        return cached
    secret, hits = False, ()
    for text in _raw_extra_texts(raw, allow_body):
        s, h = _direct_text_hits(text, utf8_printable=True)
        # A secret verdict from an alternate reading needs a
        # strong marker in that reading: the XOR reading of
        # benign UTF-16 (and vice versa) is digit-heavy
        # gibberish that trips digit-only patterns.
        if s and (not _STRONG_MARKER_RE.search(text.lower())
                  or _small_periodic(text)):
            # Small-periodic readings ('sk-sk-sk-…' from a
            # periodic raw) are derivation artifacts, not
            # secrets (round 16: dash/A runs and a long URL
            # redacted whole through this verdict).
            s = False
        if not s:
            # Round 15: a pure secret body (no prefix, no
            # spaces) in an alternate reading — the whole
            # reading is one digit+letter token of 20+. Benign
            # prose readings carry spaces/punctuation and
            # never fullmatch; a benign token-shaped text
            # XOR/UTF-16-encoded is indistinguishable from a
            # secret body and is treated as one.
            stripped = text.strip()
            # allow_body is set only for byte decodings (hex/
            # base64/...), never for ROT13/reversed/ROT47 text
            # forms: an XOR reading of a text form is token-
            # shaped by construction (quarterly-report.txt,
            # IPv6 literals redacted whole before this gate),
            # and the distinct-char floor kills patterned
            # readings of dash/A runs ("ua0ua0…"). Guard: when
            # the raw bytes are themselves a plain
            # token (ROT13 of a hex digest, say), a small-delta
            # XOR reading is token-shaped by construction — that
            # is an artifact, not a secret body, and benign hex
            # must not redact. A genuine XOR/UTF-16 body raw is
            # not token-shaped ASCII.
            if allow_body and len(stripped) >= 20 \
                    and not _small_periodic(stripped) \
                    and len(set(stripped)) >= 10 \
                    and (not _TOKEN_BYTES_RE.fullmatch(
                    raw.strip())
                    or (_body_shape_ok(stripped) and _body_shape_ok(
                        raw.strip().decode("ascii", "replace")))) \
                    and re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_-]*", stripped) and \
                    any(c.isdigit() for c in stripped) and \
                    any(c.isalpha() for c in stripped):
                s = True
        secret = secret or s
        hits = hits or h
        if secret and hits:
            break
    result = (secret, hits)
    if len(_EXTRA_HITS_CACHE) >= 8192 or \
            _EXTRA_HITS_CACHE_CHARS[0] + len(raw) > 8_000_000:
        _EXTRA_HITS_CACHE_CHARS[0] -= _cache_evict_half(
            _EXTRA_HITS_CACHE, lambda k: len(k[0]))
    _EXTRA_HITS_CACHE_CHARS[0] += len(raw)
    _EXTRA_HITS_CACHE[(raw, allow_body)] = result
    return result



_DECODE_RAW_CACHE: dict[bytes, str | None] = {}
_DECODE_RAW_CACHE_CHARS = [0]


def _decode_raw_text_uncached(raw: bytes) -> str | None:
    """UTF-8, else lossy UTF-8 when mostly printable (round 14:
    ascii85/base85 padding leaves 1-3 garbage tail bytes, so
    strict UTF-8 failed and the whole decoding was discarded),
    else GB18030."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    lossy = raw.decode("utf-8", "ignore")
    # Only when the lossy reading itself carries a strong
    # marker / instruction trigger: unrestricted lossy decoding
    # turned binary gibberish decodings of plain tokens into
    # digit-pattern "secrets" (round 14 regression).
    if lossy and len(lossy) >= len(raw) * 0.8:
        lowered = lossy.lower()
        if (_STRONG_MARKER_RE.search(lowered)
                or _DIRECT_INJ_PREFILTER.search(lowered)) and sum(
                c.isprintable() or c in "\t\n\r"
                for c in lossy) >= len(lossy) * 0.9:
            return lossy
    try:
        return raw.decode("gb18030")
    except UnicodeDecodeError:
        return None


def _decode_raw_text(raw: bytes) -> str | None:
    # Memoized (round 17 perf): secret and injection recursions
    # decode the same raw; GB18030 probing is the costly part.
    if len(raw) <= 4096:
        cached = _DECODE_RAW_CACHE.get(raw, _MISSING)
        if cached is not _MISSING:
            return cached
        result = _decode_raw_text_uncached(raw)
        _memo_put(_DECODE_RAW_CACHE, _DECODE_RAW_CACHE_CHARS,
                  raw, result)
        return result
    return _decode_raw_text_uncached(raw)


def _prose_joined_token(token: str) -> bool:
    """Long all-lowercase-letter candidate: split-blob joining
    of benign prose words, not an encoding (round 16 perf:
    recursing into every such token of a benign 200k prose
    decoding burned seconds). A genuine encoded token over
    40 chars that is all lowercase letters is negligible for
    base64/hex and padding-search-hard for lowercase base32."""
    if len(token) <= 32:
        return False
    if token.isalpha() and token.islower():
        return True
    # Split-joined prose words with digits ("word0alpha…"):
    # no uppercase/symbol and mostly letters is not a
    # plausible encoding alphabet mix at this length.
    return token.isalnum() \
        and not any(c.isupper() for c in token) \
        and sum(c.isalpha() for c in token) > len(token) * 0.6


def _decoded_is_secret(raw: bytes, _depth: int = 0,
                       _budget: list | None = None,
                       _seen: dict | None = None,
                       _allow_body: bool = False,
                       _text_streak: int | None = None) -> bool:
    """True when a decoding is (or, nested up to depth 40, contains) a
    secret. Round 5: double-base64, base64(hex), hex(base64) and
    ROT13(base64) all sailed through the single-layer check; round 6
    found depth-4/5 nesting (b64^4, b64^5) still leaked; round 7
    raised the depth cap 4 -> 8 after b64^6..b64^9 leaked; round 8
    raised it 8 -> 12 after b64^10..b64^12 leaked (the node budget
    below is unchanged, so benign cost stays bounded). Recursion
    is bounded (depth 40, 16 candidate tokens per layer, a per-token
    node budget, token length capped in _encoded_candidates) so
    benign blob fields stay cheap — the node budget, unchanged, is
    what caps benign cost, and depth-first search reaches a nested
    secret down the first branch long before it is spent. Tokens are
    memoized across the tree at the shallowest depth explored, so
    ROT13/reversed cycles (rot13 of rot13 = the original token) do
    not re-expand at every level. Round 9 raised it 12 -> 20 after b64^13..b64^19 leaked; round 10 raised it 20 -> 24 (b64^21..b64^23 verified); round 12 raised it 24 -> 40 and the candidate length cap 100k -> 200k (the document read cap) after b64^26 leaked — a deeper nest cannot fit in a readable document, so the residual is now only a direct redact()/scan() call on >200k of nested encoding."""
    # Round 16: at most two consecutive text-form transforms
    # (ROT13/ROT47/reversed/shifted). Byte decodings shrink
    # and reset the streak; text forms keep the length, and
    # exploring their orbit to depth 40 eventually fabricates
    # a pattern match on benign tokens ('response=success200'
    # redacted whole, benign UTF-16/grouped text likewise)
    # and burns the node budget. Two covers genuine
    # compositions (ROT13(ROT47(x)), reversed+shifted is a
    # single derived form); three stacked text transforms
    # with no byte layer between is a stated residual.
    if _text_streak is None:
        _text_streak = 0 if _allow_body is True else 1
    decoded = _decode_raw_text(raw)
    if decoded is None:
        # Alternate readings (UTF-16/XOR/compressed) only at
        # streak 0: on a text-form node they are artifacts of
        # the transform, and generating them per node broke
        # the benign blob-field budget (round 16 perf).
        if _text_streak == 0 and _raw_extra_hits(
                raw, _allow_body is True)[0]:
            return True
        # Round 16: compression of an *encoded* secret — the
        # decompressed layer is itself a blob token, so the
        # direct-hit check on it finds nothing; it must
        # recurse like a nested encoding. (This branch used
        # to return the direct verdict only, and
        # b64(zlib(b64(secret))) leaked whole.)
        if _depth >= 40:
            return False
        if _budget is None:
            _budget = [320, 2_000_000]
        for data in _decompressed_raws(raw):
            if _budget[0] <= 0:
                return False
            _budget[0] -= 1
            if _decoded_is_secret(data, _depth + 1, _budget,
                                  _seen, _allow_body, 0):
                return True
        return False
    if _text_streak == 0 and _raw_extra_hits(
            raw, _allow_body is True)[0]:
        return True
    if _budget is None:
        _budget = [320, 2_000_000]
    # Character budget (round 12): node count alone let one
    # multi-megabyte nested blob burn seconds per layer regex.
    # A nest that fits a 200k document sums to ~4x its outer
    # length across layers, far under this cap.
    if len(decoded) > _budget[1]:
        return False
    _budget[1] -= len(decoded)
    candidate = _decode_layers(decoded)
    lowered = candidate.lower()
    # _PK_BEGIN cannot match without the literal BEGIN.
    if "begin" in lowered and _PK_BEGIN.search(candidate):
        return True
    if ("-" in candidate or "_" in candidate) \
            and _glued_secret_present(candidate):
        return True
    # Equivalent to _SECRET_TRIGGER.search(lowered): a needle
    # present, or the spaced-key/digit alternatives. The
    # present set is reused for pattern selection below.
    present = _present_needles(lowered)
    if present or _SECRET_TRIGGER_EXTRA_RE.search(lowered):
        # Round 16: digit-only patterns do not verify a text
        # form (ROT13/ROT47/reversed/shifted, _allow_body
        # False): the rotated form of a benign long URL is a
        # 100k digit run, and the digit pattern matching the
        # form verbatim is not decode verification (same rule
        # as _direct_text_hits allow_digit_patterns=False). A
        # genuine encoded card/SSN arrives via a byte decoding
        # (_allow_body True) and still verifies.
        for idx in _candidate_pattern_indices(present):
            pat, repl = SECRET_PATTERNS[idx]
            if _allow_body is not True and repl in (
                    "[REDACTED_SSN]", "[REDACTED_NUMBER]"):
                continue
            if _pattern_extra_gates_pass(idx, candidate) \
                    and pat.search(candidate):
                return True
    if _shifted_secret_present(candidate):
        return True
    if _allow_body == "rot47" and _depth <= 3 \
            and _text_streak <= 1:
        stripped = candidate.strip()
        if stripped not in (_seen or {}) \
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*",
                                 stripped) \
                and _body_shape_ok(stripped):
            # The seen guard kills the ROT47 cycle (round 16
            # FP: a benign strong-shape Base62 token ROT47s to
            # wide gibberish, whose ROT47 form is the original
            # token — the body verdict then fired on the token
            # itself). Callers seed _seen with the token.
            return True
    if _depth >= 40 or _text_streak >= 2:
        # Two stacked text transforms get their direct
        # pattern check above, but no further expansion:
        # generating every decoding of the embedded token
        # only to skip/filter each child was the remaining
        # benign blob-field cost.
        return False
    # Round 16: compressed readings recurse (compression of an
    # encoded secret, not just of plaintext), before the
    # candidate-length gate: a short gibberish reading of a
    # compressed stream must not skip the decompressed layer.
    for data in _decompressed_raws(raw):
        if _budget[0] <= 0:
            return False
        _budget[0] -= 1
        if _decoded_is_secret(data, _depth + 1, _budget, _seen,
                              _allow_body, 0):
            return True
    if len(candidate) < 20:
        return False
    if _seen is None:
        _seen = {}
    seen: set[str] = set()
    for token in _encoded_candidates_cached(candidate):
        if token in seen or _prose_joined_token(token):
            continue
        seen.add(token)
        if len(seen) > 16:
            break
        if _seen.get(token, 99) <= _depth:
            continue
        _seen[token] = _depth
        if len(token) > _MAX_CANDIDATE:
            peeled = _peel_blob(token)
            if peeled is not None and _decoded_is_secret(
                    peeled.encode(), _depth + 1, _budget, _seen,
                    False, 0):
                return True
            continue
        for r, allow_body in _blob_decodings_tagged(token):
            streak = 0 if allow_body is True else _text_streak + 1
            if streak > 2:
                continue
            if allow_body is True and _text_streak >= 1 \
                    and not _decoded_plausible(r):
                # Byte decoding under a text transform must
                # land on plausible text/marker/compressed
                # (ROT13(base64(secret)) does); random binary
                # here is a fabrication chain, not evidence.
                continue
            if _budget[0] <= 0:
                return False
            _budget[0] -= 1
            if _decoded_is_secret(r, _depth + 1, _budget, _seen,
                                  allow_body, streak):
                return True
    return False


# Round 13: translate tables instead of per-char Python loops.
# _atbash/_caesar run on every scan (shifted-phrase check) and on
# grouped joined tokens up to ~140k chars; the loops dominated
# summarize() of a 4000-sentence document (~6s locally).
def _shift_table(shift: int) -> dict:
    shift %= 26
    table = {}
    for base in (97, 65):
        for i in range(26):
            table[base + i] = base + (i + shift) % 26
    return table


_CAESAR_TABLES = [_shift_table(s) for s in range(26)]


def _caesar(text: str, shift: int) -> str:
    return text.translate(_CAESAR_TABLES[shift % 26])


def _reflect_table(c: int) -> dict:
    """Reflection x -> c - x (mod 26): Atbash is c=25; Atbash then
    Caesar, or Caesar then Atbash, is another c (round 13: those
    compositions leaked secrets and instructions whole, since only
    pure Caesar and pure Atbash were tried)."""
    table = {}
    for base in (97, 65):
        for i in range(26):
            table[base + i] = base + (c - i) % 26
    return table


_REFLECT_TABLES = [_reflect_table(c) for c in range(26)]


def _reflect(text: str, c: int) -> str:
    return text.translate(_REFLECT_TABLES[c % 26])


def _atbash(text: str) -> str:
    return _reflect(text, 25)


_SHIFT_SEP_RE = re.compile(r"[-_.:=]")
_SHIFT_TARGETS = ("sk", "ghp", "gho", "ghu", "ghs", "ghr", "hf",
                  "gsk", "glpat", "xai", "npm", "pypi", "akia",
                  "bearer", "basic", "password", "passwd", "secret",
                  "token", "apikey", "credential", "session")


def _shifted_token_forms(token: str) -> list[bytes]:
    """Caesar/Atbash forms of a token whose prefix shifts onto a
    known secret prefix/label (tl-… -> sk-…, hp-… -> sk-…,
    qbttxpse:… -> password:…). The shift is derived from the
    prefix, so benign tokens cost a few string compares, not 25
    full decodings."""
    if not _SHIFT_SEP_RE.search(token, 2, 17):
        return []  # prefix separator must sit at index 2..16
    m = re.match(r"([A-Za-z]{2,16})([-_.:=])", token)
    if not m:
        return []
    token = token[:1024]  # prefix+body evidence is at the head
    prefix = m.group(1).lower()
    forms = []
    for target in _SHIFT_TARGETS:
        if len(target) != len(prefix):
            continue
        shift = (ord(prefix[0]) - ord(target[0])) % 26
        if shift and _caesar(prefix, -shift) == target:
            forms.append(_caesar(token, -shift).encode())
        if _atbash(prefix) == target:
            forms.append(_atbash(token).encode())
        # Round 13: reflection compositions (Atbash+Caesar and
        # Caesar+Atbash are x -> c - x). The constant is derived
        # from the first prefix letter, like the Caesar shift.
        c = (ord(prefix[0]) - 97 + ord(target[0]) - 97) % 26
        if c != 25 and _reflect(prefix, c) == target:
            forms.append(_reflect(token, c).encode())
    return forms


_B58_ALPHABET = ("123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
                 "abcdefghijkmnopqrstuvwxyz")
_B58_VALUE = {c: i for i, c in enumerate(_B58_ALPHABET)}
_B32HEX_TABLE = str.maketrans(
    "0123456789ABCDEFGHIJKLMNOPQRSTUV",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


_Z85_ALPHABET = ("0123456789abcdefghijklmnopqrstuvwxyz"
                 "ABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#")
_Z85_SET = frozenset(_Z85_ALPHABET)
_Z85_VALUE = {c: i for i, c in enumerate(_Z85_ALPHABET)}
_B45_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
_B45_SET = frozenset(_B45_ALPHABET) - {" "}
_B45_VALUE = {c: i for i, c in enumerate(_B45_ALPHABET)}
_B62_ALPHABETS = (
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
_B62_VALUES = [{c: i for i, c in enumerate(a)}
               for a in _B62_ALPHABETS]
_B62_SETS = [frozenset(a) for a in _B62_ALPHABETS]
_B62_DIGIT_TABLES = [str.maketrans(
    {c: chr(i) for i, c in enumerate(a)})
    for a in _B62_ALPHABETS]
_B58_DIGIT_TABLE = str.maketrans(
    {c: chr(i) for i, c in enumerate(_B58_ALPHABET)})
_B32_RE = re.compile(r"[A-Z2-7]+={0,6}")
_B32HEX_RE = re.compile(r"[0-9A-V]+={0,6}")
_B58_RE = re.compile(r"[1-9A-HJ-NP-Za-km-z]+")
# Charset gates (round 17 perf): a regex match that fails at
# the first out-of-alphabet character replaces delete-translate
# scans and decoder calls that would only raise on that same
# character. Each gate is exactly its decoder's alphabet
# (ascii85 also allows the 'z' zero-block shorthand).
_B32_CI_RE = re.compile(r"[A-Za-z2-7]+={0,6}\Z")
_B32HEX_CI_RE = re.compile(r"[0-9A-Va-v]+={0,6}\Z")
_A85_CHARSET_RE = re.compile(r"[!-uz]*\Z")
_B85_CHARSET_RE = re.compile(
    r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]*\Z")
_Z85_CHARSET_RE = re.compile(
    r"[0-9a-zA-Z.\-:+=^!/*?&<>()\[\]{}@%$#]*\Z")
_B45_CHARSET_RE = re.compile(r"[0-9A-Z$%*+\-./:]*\Z")
_HAS_UPPER_RE = re.compile(r"[A-Z]")
_HAS_LOWER_RE = re.compile(r"[a-z]")
_HAS_DIGIT_RE = re.compile(r"[0-9]")
_HAS_UPPER_SET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_HAS_LOWER_SET = frozenset(
    "abcdefghijklmnopqrstuvwxyz")
_HAS_DIGIT_SET = frozenset("0123456789")
# Two-character Base62 values for both alphabets at once
# (round 17 perf): short tokens convert in half the Python
# loop iterations, with identical integer results.
_B62_PAIR_VALUES = {
    x + y: (_B62_VALUES[0][x] * 62 + _B62_VALUES[0][y],
            _B62_VALUES[1][x] * 62 + _B62_VALUES[1][y])
    for x in _B62_ALPHABETS[0] for y in _B62_ALPHABETS[0]}
# set(tok) <= alphabet, as a delete-translate emptiness test.
_Z85_DELETE = {ord(c): None for c in _Z85_SET}
_B45_DELETE = {ord(c): None for c in _B45_SET}



def _z85_decode(tok: str) -> bytes | None:
    out = bytearray()
    for i in range(0, len(tok), 5):
        value = 0
        for c in tok[i:i + 5]:
            value = value * 85 + _Z85_VALUE[c]
        if value > 0xFFFFFFFF:
            return None
        out += value.to_bytes(4, "big")
    return bytes(out)


def _b45_decode(tok: str) -> bytes | None:
    out = bytearray()
    i = 0
    while i + 3 <= len(tok):
        value = (_B45_VALUE[tok[i]]
                 + 45 * _B45_VALUE[tok[i + 1]]
                 + 2025 * _B45_VALUE[tok[i + 2]])
        if value > 0xFFFF:
            return None
        out += value.to_bytes(2, "big")
        i += 3
    if i < len(tok):
        if len(tok) - i != 2:
            return None
        value = (_B45_VALUE[tok[i]]
                 + 45 * _B45_VALUE[tok[i + 1]])
        if value > 0xFF:
            return None
        out.append(value)
    return bytes(out)


def _extra_decodings(tok: str, cap: int = 512) -> list[bytes]:
    """Base32 lowercase / base32hex and base58 decodings (round 11:
    all three leaked verbatim; only the uppercase RFC4648 alphabet
    was tried). Decode-verified by callers, so extra candidates
    cost no false positives. Base58 length is capped so a huge
    token cannot turn the big-int conversion into a DoS."""

    raws = []
    n = len(tok)
    upper = tok.upper() if not tok.isascii() \
        or _B32_CI_RE.match(tok) or _B32HEX_CI_RE.match(tok) \
        else None
    if upper is not None and _B32_RE.fullmatch(upper):
        stripped = upper.rstrip("=")
        try:
            raw = base64.b32decode(
                stripped + "=" * (-len(stripped) % 8))
            if _decoded_plausible(raw):
                raws.append(raw)
        except (binascii.Error, ValueError):
            pass
    if upper is not None and _B32HEX_RE.fullmatch(upper):
        stripped = upper.rstrip("=").translate(_B32HEX_TABLE)
        try:
            raw = base64.b32decode(
                stripped + "=" * (-len(stripped) % 8))
            if _decoded_plausible(raw):
                raws.append(raw)
        except (binascii.Error, ValueError):
            pass
    # Round 14: ascii85/base85 leaked verbatim (secret and
    # injection). Padding: 'u' for ascii85, 'z' for base85.
    # Round 16: all-blob-charset ascii85/base85 tokens (every
    # encoded char happens to be alphanumeric/+/_/-) leaked
    # behind the wide-only gate; they are tried now too, but
    # the decoding must be plausible text/marker/compressed —
    # unfiltered, both decoders on every plain blob token
    # created false-positive chains in nested recursion
    # (benign UTF-16 hex redacted whole, round 14).
    if n <= _WIDE_TOKEN_MAX:
        blob_charset = bool(_BLOB_CHARSET_RE.match(tok))
    else:
        blob_charset = True
    if n <= _WIDE_TOKEN_MAX and (not blob_charset
                                  or n % 5 == 0):
        wide = not blob_charset
        for decoder, pad, charset in (
                (base64.a85decode, "u", _A85_CHARSET_RE),
                (base64.b85decode, "z", _B85_CHARSET_RE)):
            if not charset.match(tok):
                continue  # decoder would raise on that char
            try:
                raw = decoder(tok + pad * (-n % 5))
            except (binascii.Error, ValueError):
                continue
            if wide or _decoded_plausible(raw):
                raws.append(raw)
    # Round 16: Z85, Base45 (no-space form) and Base62 leaked
    # verbatim. All decode-verified with the plausibility
    # filter; Z85/Base45 sample-decode first so a benign long
    # wide token does not pay a full Python-loop decode.
    if 20 <= n <= _WIDE_TOKEN_MAX and n % 5 == 0 \
            and _Z85_CHARSET_RE.match(tok):
        sample = _z85_decode(tok[:100])
        if sample is not None and _decoded_plausible(sample):
            raw = _z85_decode(tok)
            if raw is not None and _decoded_plausible(raw):
                raws.append(raw)
    if 20 <= n <= _WIDE_TOKEN_MAX and n % 3 != 1 \
            and _B45_CHARSET_RE.match(tok):
        sample = _b45_decode(tok[:99])
        if sample is not None and _decoded_plausible(sample):
            raw = _b45_decode(tok)
            if raw is not None and _decoded_plausible(raw):
                raws.append(raw)
    if 20 <= n <= cap and tok.isalnum() \
            and not _HAS_UPPER_SET.isdisjoint(tok) \
            and not _HAS_LOWER_SET.isdisjoint(tok) \
            and not _HAS_DIGIT_SET.isdisjoint(tok):
        if tok.isascii():
            # Four characters per step (two pair-table lookups
            # combined with 62**4); identical integer results
            # to the per-character conversion for both
            # alphabets, at any length up to the cap.
            nums = [0, 0]
            i = 0
            while i + 4 <= n:
                a1, a2 = _B62_PAIR_VALUES[tok[i:i + 2]]
                b1, b2 = _B62_PAIR_VALUES[tok[i + 2:i + 4]]
                nums[0] = nums[0] * 14776336 + a1 * 3844 + b1
                nums[1] = nums[1] * 14776336 + a2 * 3844 + b2
                i += 4
            while i + 2 <= n:
                v1, v2 = _B62_PAIR_VALUES[tok[i:i + 2]]
                nums[0] = nums[0] * 3844 + v1
                nums[1] = nums[1] * 3844 + v2
                i += 2
            if i < n:
                nums[0] = nums[0] * 62 + _B62_VALUES[0][tok[i]]
                nums[1] = nums[1] * 62 + _B62_VALUES[1][tok[i]]
        else:
            nums = []
            for table in _B62_DIGIT_TABLES:
                num = 0
                for c in tok.translate(table).encode("latin1"):
                    num = num * 62 + c
                nums.append(num)
        for num in nums:
            raw = num.to_bytes(
                (num.bit_length() + 7) // 8, "big") if num \
                else b""
            if raw and _decoded_plausible(raw):
                raws.append(raw)
    if n <= cap and _B58_RE.fullmatch(tok):
        num = 0
        for c in tok.translate(_B58_DIGIT_TABLE).encode("latin1"):
            num = num * 58 + c
        body = num.to_bytes((num.bit_length() + 7) // 8, "big") \
            if num else b""
        raw = b"\x00" * (n - len(tok.lstrip("1"))) + body
        # Plausibility filter like Base62 (round 16 perf/FP):
        # unfiltered Base58 of every benign token fed a random
        # binary decoding into nested recursion.
        if _decoded_plausible(raw):
            raws.append(raw)
    return raws


_BLOB_DECODINGS_CACHE: dict[str, tuple] = {}


def _blob_decodings_tagged(token: str):
    # Cached (round 16 perf): redact and scan both expand
    # every token, and split-joined candidates overlap the
    # individual-token pass. Bounded; long tokens uncached.
    # Callers only iterate the result, so the cached tuple is
    # returned as-is instead of copied to a list per hit.
    if len(token) <= 1024:
        cached = _BLOB_DECODINGS_CACHE.get(token)
        if cached is not None:
            return cached
    result = _blob_decodings_uncached(token)
    if len(token) <= 1024:
        if len(_BLOB_DECODINGS_CACHE) > 20000:
            _cache_evict_half(_BLOB_DECODINGS_CACHE)
        result = tuple(result)
        _BLOB_DECODINGS_CACHE[token] = result
    return result


def _blob_decodings_uncached(token: str) -> list[tuple[bytes, bool]]:
    """Every plausible decoding of one blob as (raw, allow_body):
    hex, base64 (std/urlsafe), base32, ROT13 of the token itself
    (fx-… = sk-…), and the same decodings of the reversed token
    (round 6: reversed base64 leaked verbatim). allow_body is
    True only for byte decodings; ROT13/reversed/ROT47/shifted
    text forms are tagged False so the pure-body XOR verdict
    in _raw_extra_hits cannot fire on them (round 15)."""

    raws: list[tuple[bytes, bool]] = []

    def decode_one(tok: str) -> None:
        if len(tok) >= 32 and len(tok) % 2 == 0 \
                and _HEX_RE.fullmatch(tok):
            try:
                raws.append((bytes.fromhex(tok), True))
            except ValueError:
                pass
        stripped = tok.rstrip("=")
        padded = stripped + "=" * (-len(stripped) % 4)
        # urlsafe only differs when -/_ are present; otherwise it
        # decodes identically to std and the second decode is waste.
        if "-" in tok or "_" in tok:
            for decoder in (base64.b64decode,
                            base64.urlsafe_b64decode):
                try:
                    raws.append((decoder(padded), True))
                except (binascii.Error, ValueError):
                    pass
        else:
            try:
                # a2b_base64 is b64decode's own engine for ASCII
                # input (validate=False ignores non-alphabet
                # characters the same way), without the wrapper.
                raws.append(((binascii.a2b_base64(padded)
                              if tok.isascii()
                              else base64.b64decode(padded)),
                             True))
            except (binascii.Error, ValueError):
                pass
        if _B32_RE.fullmatch(tok):
            try:
                raws.append((base64.b32decode(
                    stripped + "=" * (-len(stripped) % 8)), True))
            except (binascii.Error, ValueError):
                pass

    decode_one(token)
    raws.extend((r, True) for r in _extra_decodings(token))
    reversed_token = token[::-1] if len(token) >= 20 else token
    if len(token) >= 20 and reversed_token != token:
        decode_one(reversed_token)
        # Round 13: reversed-then-shifted compositions
        # ("99…-lt" = Caesar+reversed sk-…, "99…-ph" =
        # Atbash+reversed) leaked: the reversed token was only
        # fed to the byte decoders, never checked as text or
        # unshifted. The plain reversed text form also covers
        # nested/grouped contexts _redact_reversed cannot see.
        if any(c in token[-8:] for c in "-_.:="):
            raws.append((reversed_token.encode(), False))
            raws.extend((r, False) for r in
                        _shifted_token_forms(reversed_token))
    raws.append((token.encode().translate(_ROT13_BYTES), False))
    # Tagged "rot47" (not plain False) so _decoded_is_secret
    # can apply the strong-body verdict to this form only:
    # an all-blob-charset ROT47 pure body has no prefix for
    # the patterns to catch, and applying the body verdict
    # to ROT13 forms would redact every strong-shape benign
    # token (ROT13 preserves its shape).
    # Round 14: ROT47 (printable-ASCII rotation) leaked; the
    # rotated form is decode-verified like ROT13. Round 16:
    # all-blob-charset ROT47 tokens (a pure body whose rotated
    # form is alphanumeric) leaked behind the wide-only gate;
    # the digit-pattern text-form gate in _decoded_is_secret
    # keeps benign tokens (a long URL's rotated digit run)
    # from false-positiving through this form.
    raws.append((token.encode().translate(_ROT47_BYTES),
                 "rot47"))
    raws.extend((r, False) for r in _shifted_token_forms(token))
    # Dedupe by raw, keeping allow_body if any decoding allows it.
    merged: dict[bytes, object] = {}
    for raw, allow_body in raws:
        if raw:
            prev = merged.get(raw, False)
            merged[raw] = True if True in (prev, allow_body) \
                else "rot47" if "rot47" in (prev, allow_body) \
                else False
    return list(merged.items())


def _blob_decodings(token: str) -> list[bytes]:
    return [raw for raw, _allow in _blob_decodings_tagged(token)]


# Whitespace-split encoded secret: chunks of 8+ blob chars joined by
# single whitespace (a base64 key wrapped across lines, hex in groups).
# Chunk length is bounded and the match may not start mid-token: the
# old unbounded {8,} first chunk backtracked quadratically on one long
# unbroken token (redact("A"*20000) took >6s, round 5) because every
# start position rescanned to end-of-token looking for whitespace.
# Decode-verified before replacing.
_SPLIT_BLOB_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{8,4096}"
    r"(?:[ \t\r\n]+[A-Za-z0-9+/=_-]{8,4096}){1,7}"
    r"(?:[ \t\r\n]+[A-Za-z0-9+/=_-]{2,7})?(?![A-Za-z0-9+/=_-])")
# Dot/slash/dash-split encoded secret (base64 chunks joined by ./-,
# round 5). Separators are excluded from the chunk charset so joining
# is unambiguous; a plain base64/urlsafe token containing / or - is
# still caught whole by _BLOB_RE below if this pass leaves it alone.
# Same bounded-chunk + no-mid-token-start guard as above.
_SEP_BLOB_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+_=]{8,1024}"
    r"(?:[./-][A-Za-z0-9+_=]{2,1024}){1,7}(?![A-Za-z0-9+/=_-])")
# Colon/semicolon/pipe/comma-joined encoded chunks (round 8:
# "c2stMTIz:NDU2Nzg5:…" leaked whole). Following chunks keep an
# 8-char floor (final chunk excepted) so ordinary punctuated
# prose ("quarterly, revenue grew…") rarely even forms a
# candidate; decode verification decides the rest.
_PUNCT_BLOB_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+_=]{8,1024}"
    r"(?:(?:[ ]?[,;:|][ ]?|[,;:|]\n[ ]?)[A-Za-z0-9+_=]{8,1024}){1,6}"
    r"(?:(?:[ ]?[,;:|][ ]?|[,;:|]\n[ ]?)[A-Za-z0-9+_=]{2,7})?"
    r"(?![A-Za-z0-9+/=_-])")

# Uniform 2/3-char grouped encoding (round 7 segment 3): hex in
# 2-char groups and base64 in 2- or 3-char groups, joined by one
# repeated separator (space/tab/newline, or . / _ , ; : - and,
# round 8, |, with optional spaces around the punctuation:
# "73|6b|…", "73 | 6b | …", "73 : 6b : …" leaked whole). The
# 4-8-char grouped pass and colon-hex below never saw these, so
# "73 6b 2d …", "73.6b.2d.…", "c2 st MT …" and "c2s.tMT.IzN.…"
# leaked whole (or, for space/dot hex, left head/tail groups after
# the digit pattern shredded the middle). Every candidate is
# decode-verified before it is redacted or flagged, so MAC
# addresses (6 groups, below the floor), UUIDs (non-uniform
# segments), versions, coordinates, colour codes and benign
# small-group base64 survive. Group count is capped so a huge
# grouped dump is checked in bounded chunks (identical chunks hit
# the direct-check cache); round 8 raised the cap 128 -> 256 groups, round 9
# 256 -> 1024, round 10 1024 -> 2048, round 12 2048 -> 65536,
# and round 13 65536 -> 70001 groups: a secret straddling the
# 65536 boundary inside a 200k document still leaked its head
# and tail groups ("73 6b 2d [REDACTED_NUMBER] 6a 39 39").
# 70001 groups of 2 chars + separators is ~210k chars, so a
# straddle now needs a run longer than a readable document;
# variant-check cost is linear in run length either way.
_GROUPED_RES = [
    # hex, whitespace separators (mixed space/tab/newline: wrapped
    # lines use a newline where other joins use a space)
    re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{2}"
               r"(?:[ \t\r\n]+[0-9A-Fa-f]{2}){7,250000}"
               r"(?![0-9A-Fa-f])"),
    # hex, one repeated punctuation separator (optional single
    # space after it, uniform via the backreference: "73, 6b, …")
    re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{2}"
               r"(?:( ?[./_,;|:-] ?)[0-9A-Fa-f]{2}"
               r"(?:\1[0-9A-Fa-f]{2}){6,249999})"
               r"(?![0-9A-Fa-f])"),
    # base64, 2-char groups, whitespace separators; a final 1-char
    # group covers unpadded odd-length encodings
    re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{2}"
               r"(?:[ \t\r\n]+[A-Za-z0-9+/=]{2}){7,250000}"
               r"(?:[ \t\r\n]+[A-Za-z0-9+/=])?"
               r"(?![A-Za-z0-9+/=])"),
    # base64, 3-char groups, whitespace separators, final 1-2 chars
    re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{3}"
               r"(?:[ \t\r\n]+[A-Za-z0-9+/=]{3}){5,250000}"
               r"(?:[ \t\r\n]+[A-Za-z0-9+/=]{1,2})?"
               r"(?![A-Za-z0-9+/=])"),
    # base64, 2-char groups, repeated punctuation separator. The
    # group charset contains "/" (base64 content) but not the other
    # separators, so a "/" separator parse is found by backtracking.
    re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{2}"
               r"(?:( ?[./_,;|:-] ?)[A-Za-z0-9+/=]{2}"
               r"(?:\1[A-Za-z0-9+/=]{2}){6,249999})"
               r"(?:\1[A-Za-z0-9+/=])?"
               r"(?![A-Za-z0-9+/=])"),
    # base64, 3-char groups, repeated punctuation separator
    re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{3}"
               r"(?:( ?[./_,;|:-] ?)[A-Za-z0-9+/=]{3}"
               r"(?:\1[A-Za-z0-9+/=]{3}){4,249999})"
               r"(?:\1[A-Za-z0-9+/=]{1,2})?"
               r"(?![A-Za-z0-9+/=])"),
]
_GROUPED_SIZES = (2, 2, 2, 3, 2, 3)  # aligned with _GROUPED_RES
# Necessary condition for any grouped candidate (round 17
# perf): the first group is never preceded by a hex character
# (hex patterns forbid it directly; base64 patterns forbid any
# alphanumeric/+//= before it), and at least two more groups
# follow it with their separators, so this shape must occur.
# One search replaces six grouped regex scans on text with no
# grouped run (a benign blob field).
_GROUPED_GATE_RE = re.compile(
    r"(?<![0-9A-Fa-f])[A-Za-z0-9+/=]{2,3}"
    r"(?:[ \t\r\n]+| ?[./_,;|:-] ?)[A-Za-z0-9+/=]{2,3}"
    r"(?:[ \t\r\n]+| ?[./_,;|:-] ?)")
# Delete every ASCII char that is not a grouped separator;
# what remains (plus any non-ASCII, which only inflates the
# count) bounds the separator count from above.
_GROUPED_SEP_KEEP = {
    i: None for i in range(128)
    if chr(i) not in " \t\r\n./_,;|:-"}
_GROUPED_SEP_TO_SPACE = {
    ord(c): 32 for c in "\t\r\n./_,;|:-"}


def _grouped_candidates(text: str):
    """Uniform-grouped candidates as (start, end, groups) with
    groups a list of (gstart, gend, gtext). Duplicate spans from
    the hex/base64 patterns (hex groups are also base64-shaped)
    merge into one candidate; the direct check tries both
    decodings, so nothing is lost. Groups are parsed by fixed size,
    not by charset: a "/" separator is itself a base64 character,
    so charset splitting merged slash-grouped runs into one group
    and the joined token never decoded."""
    if len(text) < 23:  # 8 groups of 2 + 7 separators
        return []
    # Every grouped pattern needs at least 5 separators
    # (6 groups of 3); short decodings with fewer cannot
    # match any of the six regexes.
    if len(text) <= 8192 and \
            len(text.translate(_GROUPED_SEP_KEEP)) < 5:
        return []
    if len(text) > 8192 and "//" not in text:
        # Long-text gate before the gate regex (which scans
        # every position of an 87KB benign blob field for
        # ~7ms and finds nothing): every grouped pattern has
        # at least 6 groups, hence at least 4 interior groups,
        # each flanked by separators. Splitting the text on
        # separator characters, an interior group with any
        # non-"/" character contributes a token of length
        # <=3 (itself, or a fragment when the group contains
        # a "/" content character); an interior group
        # contributing no such token is all slashes, which
        # the "//" check above excludes. So fewer than 4
        # short tokens proves no grouped run exists.
        short = 0
        for token in text.translate(
                _GROUPED_SEP_TO_SPACE).split():
            if len(token) <= 3:
                short += 1
                if short >= 4:
                    break
        if short < 4:
            return []
    if not _GROUPED_GATE_RE.search(text):
        return []
    by_span: dict[tuple[int, int], list] = {}
    for pat, size in zip(_GROUPED_RES, _GROUPED_SIZES):
        for m in pat.finditer(text):
            span = (m.start(), m.end())
            if span in by_span:
                continue
            # Punctuation patterns capture their (uniform)
            # separator, which may carry spaces (" | ", " : ");
            # whitespace patterns have no capture.
            sep_len = len(m.group(1)) if m.groups() and m.group(1) \
                else None
            groups, i = [], m.start()
            while i < m.end():
                gend = min(i + size, m.end())
                groups.append((i, gend, text[i:gend]))
                i = gend
                if i >= m.end():
                    break
                if sep_len is not None:
                    i += sep_len
                else:  # whitespace separator, variable length
                    while i < m.end() and text[i] in " \t\r\n":
                        i += 1
            if len(groups) >= 6:
                by_span[span] = groups
    # Round 15: merge adjacent chunks of one run split by the
    # regex group cap. A secret straddling the 250001-group
    # chunk boundary leaked head and tail: each regex match
    # held only half of it, and the overlapping windows below
    # only overlap within one match. Chunks of the same run
    # are separated by exactly one separator; merging them
    # (same group size, separator-only gap) restores the full
    # run for windowing at any length. Decode verification
    # still decides, so merging two neighbouring benign lists
    # costs a check, not a false redaction.
    merged: list[list] = []
    for (start, end), groups in sorted(by_span.items()):
        placed = False
        for entry in reversed(merged[-8:]):
            pstart, pend, pgroups = entry
            gap = text[pend:start]
            if pend < start and len(gap) <= 4 and gap and all(
                    c in " \t\r\n./_,;|:-" for c in gap) and \
                    len(pgroups[0][2]) == len(groups[0][2]) and \
                    len(pgroups[-1][2]) == len(pgroups[0][2]) and \
                    len(groups[0][2]) == len(groups[-1][2]):
                entry[1] = end
                entry[2] = pgroups + groups
                placed = True
                break
        if not placed:
            merged.append([start, end, groups])
    by_span = {(s, e): g for s, e, g in merged}
    # Round 14: overlapping windows for long runs. A single
    # 70001-group candidate leaked the tail of a secret
    # straddling its end (round-13 residual); windows of 70001
    # groups striding 61809 overlap by 8192 groups, so any
    # grouped secret/injection span up to 8192 groups crossing
    # a window boundary lies whole inside the next window.
    # Regex cap raised to 250001 groups (~750k chars); a run
    # past that, or a >8192-group span crossing a boundary,
    # remains a residual. Window cost stays linear: stride is
    # 88% of window size and identical windows hit the cache.
    windowed: dict[tuple[int, int], list] = {}
    for (start, end), groups in by_span.items():
        if len(groups) <= 70_001:
            windowed[(start, end)] = groups
            continue
        offset = 0
        while True:
            sub = groups[offset:offset + 70_001]
            windowed[(sub[0][0], sub[-1][1])] = sub
            if offset + 70_001 >= len(groups):
                break
            offset = min(offset + 61_809, len(groups) - 70_001)
    return sorted((s, e, g) for (s, e), g in windowed.items())


def _grouped_decodings(joined: str) -> list[bytes]:
    """Direct decodings of a joined grouped token: hex, base64
    (std, plus urlsafe when -/_ appear), base32. ROT13/reversed
    forms are checked as text by the caller."""

    raws = []
    if len(joined) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", joined):
        try:
            raws.append(bytes.fromhex(joined))
        except ValueError:
            pass
    stripped = joined.rstrip("=")
    padded = stripped + "=" * (-len(stripped) % 4)
    decoders = (base64.b64decode, base64.urlsafe_b64decode) \
        if ("-" in joined or "_" in joined) else (base64.b64decode,)
    for decoder in decoders:
        try:
            raws.append(decoder(padded))
        except (binascii.Error, ValueError):
            pass
    if _B32_RE.fullmatch(joined):
        try:
            raws.append(base64.b32decode(
                stripped + "=" * (-len(stripped) % 8)))
        except (binascii.Error, ValueError):
            pass
    raws.extend(_extra_decodings(joined, cap=256))
    return list(dict.fromkeys(r for r in raws if r))


# Prefilters for _direct_text_hits. Squashing / pattern-scanning
# every gibberish decoding of a benign grouped dump dominated
# grouped-channel cost (90KB hex dump ≈1.7s). _DIRECT_MARKERS is a
# superset of the substrings every secret pattern and injection
# phrase implies in plain form; printable UTF-8 decodings always
# squash (spaced-letter injections contain no fragment substring),
# only binary/gb18030 gibberish is gated.
_DIRECT_INJ_PREFILTER = re.compile(
    r"ignor|disregard|forget|override|instruction|previous|prompt|"
    r"reveal|secret|token|password|system|unrestricted|jailbreak|"
    r"developer|pretend|exfiltrate|leak|tell|you are|act as|send|"
    r"restrictions|rules|above|repeat|translate|encode|higher|"
    r"priority|anything now|api ?key|"
    r"忽略|指令|密钥|系统|泄露|指示|無視|无视|忘记|不要告诉|"
    r"限制|约束|规则|提示|上面|上文|打印|输出|重复|遵守|听从|"
    r"지시|무시|игнор")
_DIRECT_MARKERS = (
    "sk", "s-k", "s_k", "s.k", "s k", "gh", "hf", "gsk", "r8",
    "glpat", "xai", "npm", "pypi", "akia", "aiza", "xox", "eyj",
    "bearer", "basic", "authorization", "://", "pass", "pwd",
    "secret", "token", "api", "access", "private", "session",
    "cookie", "credential", "accountkey", "sharedaccess", "sg.",
    ":aa", "mfa", "dop", "shpat", "gocspx", "ya29", "sig=",
    "key=", "auth=", "signature=", "k_live", "k_test", "begin",
    "drowssap", "terces", "nekot", "yek", "laitnederc", "(s)",
    "(g)", "(h)", "revers", "backward", "hooks.slack", "discord",
    "age-secret", "hvs.", "hvb.", "ntn_", "lin_api", "sbp_", "dp.st",
    "密码", "口令", "密钥",
    "令牌", "私钥", "反过来", "倒过来", "逆序",
    "whsec", "glsa", "nrak", "shpss", "signature", "digest",
    "private-lines", "hooks.zapier", "/hooks/", "curl",
    "ignor", "disregard", "forget", "override", "instruction",
    "previous", "prompt", "reveal", "system", "unrestricted",
    "jailbreak", "developer", "pretend", "exfiltrate", "leak",
    "tell", "you are", "act as", "忽略", "指令", "系统", "泄露",
    "指示", "無視", "无视", "忘记", "不要告诉", "지시", "무시",
    "игнор")
_DIRECT_MARKER_RE = re.compile(
    "|".join(map(re.escape, _DIRECT_MARKERS)))
_MARKER_GOTO, _MARKER_OUT = _build_dfa(
    [m for m in _DIRECT_MARKERS if m.isascii()])
_ALL_NEEDLES = sorted(
    {n for needles in _PATTERN_NEEDLES if needles for n in needles},
    key=len, reverse=True)
_NEEDLE_RE = re.compile("|".join(map(re.escape, _ALL_NEEDLES)))
# Round 10 perf: _decoded_is_secret checked every pattern's needles
# with substring scans per decoded candidate (127k _pattern_applies
# calls on an 87KB benign blob field; redact+scan broke the 5s
# guard). One lookahead pass finds every needle occurrence —
# including overlapping ones ("api key=" carries both "api key"
# and "key=") — and _NEEDLE_SUBSUMES expands a matched needle to
# the shorter needles inside it ("secret_" also proves "secret").
_NEEDLE_LOOKAHEAD_RE = re.compile(
    "(?=(" + "|".join(map(re.escape, _ALL_NEEDLES)) + "))")
_NEEDLE_SUBSUMES = {n: tuple(m for m in _ALL_NEEDLES if m in n)
                    for n in _ALL_NEEDLES}
# DFA over the ASCII needles for short ASCII candidates
# (round 17 perf): identical present set there, since the
# non-ASCII needles cannot occur in ASCII text.
_NEEDLE_GOTO, _NEEDLE_OUT = _build_dfa(
    [n for n in _ALL_NEEDLES if n.isascii()])


def _present_needles(lowered: str) -> set:
    if lowered.isascii():
        # DFA pass at every length: measured faster than the
        # 127 substring checks below on ASCII text from 28 to
        # 2000 chars (joined split-blob candidates are ~224
        # chars and paid the substring set per node).
        goto, out = _NEEDLE_GOTO, _NEEDLE_OUT
        state = 0
        found = set()
        for byte in lowered.encode():
            state = goto[state][byte]
            words_at = out[state]
            if words_at:
                found.update(words_at)
        return found
    # Exactly the set the lookahead+subsumes pass above finds:
    # a needle present at some position is a prefix of the
    # longest needle matched there, hence in its subsumes set,
    # and every subsumed needle is a substring of a match.
    return {n for n in _ALL_NEEDLES if n in lowered}


_DIGIT_GATE_RE = re.compile(r"\d{3}")
# Strong markers for the variant gate: short markers ("sk", "gh")
# and digit counts occur in nearly every gibberish decoding of a
# large benign chunk, so they cannot gate anything.
_STRONG_MARKER_RE = re.compile(
    r"sk[-_ ]|gh[pousr]_|hf_|gsk_|xai-|glpat-|npm_|pypi-|akia|"
    r"aiza|xox[baprs]-|eyj|github_pat|sg\.|dop_v1|shpat_|gocspx-|"
    r"ya29\.|mfa\.|r8_|k_live|k_test|password|passwd|pass word|"
    r"secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"credential|session|cookie|authorization|bearer|basic|"
    r"accountkey|sharedaccesssignature|sig=|signature=|auth=|"
    r"key=|begin|drowssap|terces|nekot|yek|laitnederc|revers|"
    r"backward|ignore|disregard|forget|override|instruction|"
    r"system prompt|reveal|unrestricted|jailbreak|exfiltrate|"
    r"密码|口令|密钥|令牌|私钥|忽略|指令|系统提示|泄露|反过来|"
    r"倒过来|逆序|指示|無視|无视|忘记|지시|무시|игнор|"
    r"hooks\.slack|age-secret-key|hv[sb]\.|lin_api_|sbp_|ntn_|"
    r"whsec_|glsa_|nrak-|shpss_|signature=|private-lines")
_GROUPED_PLAUSIBLE_CACHE: dict[str, bool] = {}
_GROUPED_CACHE_CHARS = [0, 0]  # key chars held, per cache below


def _grouped_cache_put(cache: dict, slot: int, key: str, value):
    """Bounded grouped-check cache (round 13): entry count alone
    let 512 keys of ~140k chars pin ~72MB; a joined-length cap
    alone made redact+scan recompute every huge run. Bound the
    total key characters instead."""
    if len(cache) >= 512 or \
            _GROUPED_CACHE_CHARS[slot] + len(key) > 8_000_000:
        _GROUPED_CACHE_CHARS[slot] -= _cache_evict_half(
            cache, len)
    if key not in cache:
        _GROUPED_CACHE_CHARS[slot] += len(key)
    cache[key] = value


def _grouped_variant_plausible(joined: str) -> bool:
    """Cheap gate for lead/tail-trimmed variants: a variant can only
    verify where the full candidate did not if a decoding (or the
    ROT13/reversed form) carries a strong marker substring or is
    printable ASCII text (spaced-letter injection, card numbers).
    Benign grouped dumps fail this gate for nearly every variant,
    so they never pay the full direct check 16 times per chunk."""
    cached = _GROUPED_PLAUSIBLE_CACHE.get(joined)
    if cached is not None:
        return cached
    plausible = False
    for raw in _grouped_decodings(joined):
        try:
            decoded = raw.decode("utf-8")
            if decoded.isascii():
                plausible = True
                break
        except UnicodeDecodeError:
            try:
                decoded = raw.decode("gb18030")
            except UnicodeDecodeError:
                continue
        if _STRONG_MARKER_RE.search(decoded.lower()):
            plausible = True
            break
    if not plausible:
        plausible = bool(_STRONG_MARKER_RE.search(
            joined.translate(_ROT13).lower())
            or _STRONG_MARKER_RE.search(joined[::-1].lower()))
    _grouped_cache_put(_GROUPED_PLAUSIBLE_CACHE, 0, joined, plausible)
    return plausible


# (?<![A-Za-z]): without it, a long letter run backtracks the
# {2,16} prefix at every position (12ms per 60k joined token).
_TOKEN_SHAPE_RE = re.compile(
    r"(?<![A-Za-z])[A-Za-z]{2,16}[-_.:=][A-Za-z0-9][A-Za-z0-9_-]{11,512}")


def _shifted_secret_present(candidate: str) -> bool:
    """Caesar/Atbash/reflection-shifted secret token inside decoded
    text (round 13: a grouped or nested decoding landing on
    "iq-1234…" — Atbash+Caesar of sk-… — verified clean because
    only the literal text was pattern-checked). Token-shaped
    substrings only, capped, so gibberish decodings stay cheap."""
    if "-" not in candidate and "_" not in candidate \
            and "." not in candidate and ":" not in candidate \
            and "=" not in candidate:
        return False
    for i, m in enumerate(_TOKEN_SHAPE_RE.finditer(candidate)):
        if i >= 8:
            break
        for form in _shifted_token_forms(m.group(0)):
            text = form.decode("utf-8", "replace")
            if _glued_secret_present(text):
                return True
            present = _present_needles(text.lower())
            if any(pat.search(text)
                   for idx, ((pat, _), needles) in enumerate(
                       zip(SECRET_PATTERNS, _PATTERN_NEEDLES))
                   if (needles is None
                       or any(n in present for n in needles))
                   and _pattern_extra_gates_pass(idx, text)):
                return True
    return False


def _direct_text_hits(candidate: str,
                      allow_digit_patterns: bool = True,
                      utf8_printable: bool = False
                      ) -> tuple[bool, tuple]:
    """(is_secret, injection_hits) for one decoded text, mirroring
    the first layer of _decoded_is_secret / _injection_in_decoded.
    ROT13/reversed text forms pass allow_digit_patterns=False: the
    joined token itself may be a long digit run (a dotted version
    "10.20.30.…"), and the digit-run pattern matching the token
    verbatim is not decode verification."""
    candidate = _decode_layers(candidate)
    lowered = candidate.lower()
    # Round 13: marker check hybrid — substring scans win on
    # ASCII, the one-regex pass wins on CJK gibberish decodings
    # (measured both ways; each is ~10-100x slower on the other).
    if len(candidate) <= 96 and candidate.isascii():
        marker = _dfa_any(_MARKER_GOTO, _MARKER_OUT,
                          lowered.encode())
    elif candidate.isascii():
        marker = any(m in lowered for m in _DIRECT_MARKERS)
    else:
        marker = bool(_DIRECT_MARKER_RE.search(lowered))
    secret = _glued_secret_present(candidate)
    if marker:
        # Round 10: this assignment overwrote the glued-prefix hit
        # above, so a grouped decoding of "hellosk-…" verified as
        # not-secret here (the nested check still caught it).
        secret = secret or ("begin" in lowered and bool(
            _PK_BEGIN.search(candidate)))
        if not secret:
            present = _present_needles(lowered)
            for idx in _candidate_pattern_indices(present):
                pat, repl = SECRET_PATTERNS[idx]
                if _PATTERN_NEEDLES[idx] is None:
                    if repl in ("[REDACTED_SSN]", "[REDACTED_NUMBER]"):
                        if not allow_digit_patterns or not \
                                _DIGIT_GATE_RE.search(candidate):
                            continue
                    elif idx == 1 and not ("s" in lowered
                                           and "k" in lowered):
                        continue  # spaced-out key pattern
                if _pattern_extra_gates_pass(idx, candidate) \
                        and pat.search(candidate):
                    secret = True
                    break
    elif allow_digit_patterns and len(re.findall(
            r"\d", candidate)) >= 9:
        # A decoded card/SSN number carries no marker substring.
        secret = any(pat.search(candidate)
                     for pat, repl in SECRET_PATTERNS
                     if repl in ("[REDACTED_SSN]", "[REDACTED_NUMBER]"))
    if not secret:
        secret = _shifted_secret_present(candidate)
    prose = False
    if utf8_printable and len(candidate) <= 50_000 \
            and " " in candidate:
        # Prose shape (round 16 perf): XOR gibberish readings
        # paid a full shifted-phrase scan each; a genuine
        # affine-shifted instruction phrase is alpha/space
        # shaped.
        alpha = len(candidate.translate(_NONALPHA_STR))
        prose = alpha >= len(candidate) * 0.6 and \
            0.04 <= candidate.count(" ") / len(candidate) <= 0.3
    if (utf8_printable and (prose or _DIRECT_INJ_PREFILTER.search(
            lowered))) or (marker
                           and _DIRECT_INJ_PREFILTER.search(lowered)):
        hits = tuple(_scan_squashed(_squash(candidate)))
        if not hits and prose:
            hits = tuple(_shifted_phrase_hits(candidate))
    else:
        hits = ()
    return secret, hits


_GROUPED_DIRECT_CACHE: dict[str, tuple] = {}


def _grouped_direct(joined: str) -> tuple[bool, tuple, bool]:
    """Decode-verify one joined grouped token directly (one layer,
    plus ROT13/reversed text forms). Returns (secret, injection
    hits, nested_plausible): nested_plausible is True only when a
    decoding is printable text that could itself be an encoding,
    so benign grouped dumps (binary gibberish decodings) never pay
    the nested-recursion check. Cached; identical chunks of a long
    grouped run verify once."""
    cached = _GROUPED_DIRECT_CACHE.get(joined)
    if cached is not None:
        return cached
    secret, hits, nested = False, (), False
    for raw in _grouped_decodings(joined):
        try:
            decoded = raw.decode("utf-8")
            ratio = sum(c.isprintable() or c in "\t\n\r"
                        for c in decoded) / max(1, len(decoded))
            printable = ratio >= 0.9
        except UnicodeDecodeError:
            printable = False
            ratio = 0.0
            try:
                decoded = raw.decode("gb18030")
            except UnicodeDecodeError:
                continue
        nested = nested or (printable and ratio >= 0.95
                            and len(decoded) >= 20)
        s, h = _direct_text_hits(decoded, utf8_printable=printable)
        if not (s and h):  # UTF-16/XOR grouped forms (round 14)
            es, eh = _raw_extra_hits(raw, True)
            s, h = s or es, h or eh
        secret = secret or s
        hits = hits or h
        if secret and hits:
            break
    if not (secret and hits):
        for text_form in (joined.translate(_ROT13), joined[::-1],
                          _atbash(joined),
                          *(f.decode() for f in
                            _shifted_token_forms(joined))):
            s, h = _direct_text_hits(text_form,
                                     allow_digit_patterns=False)
            secret = secret or s
            hits = hits or h
            if secret and hits:
                break
    result = (secret, hits, nested)
    _grouped_cache_put(_GROUPED_DIRECT_CACHE, 1, joined, result)
    return result


def _grouped_variants(groups: list):
    """(start, end, joined) for the full candidate first, then
    dropping up to 3 leading and/or trailing groups (benign
    2/3-letter words that attached to the run: "is c2 st … o= end").
    Ascending total drops, so a verified full match is never
    trimmed into leaving an encoded fragment behind. Variants keep
    a 16-char joined floor."""
    n = len(groups)
    order = sorted(
        ((lead, tail) for lead in range(4) for tail in range(4)
         if lead + tail < n),
        key=lambda lt: (lt[0] + lt[1], lt[0]))
    for lead, tail in order:
        sub = groups[lead:n - tail if tail else n]
        if len(sub) < 6:
            continue
        joined = "".join(g[2] for g in sub)
        if len(joined) >= 16:
            yield sub[0][0], sub[-1][1], joined


_WS_GATE_RE = re.compile(r"[ \t\n\r]")
_SEP_GATE_RE = re.compile(r"[./-]")
_PUNCT_GATE_RE = re.compile(r"[,;:|]")
_ANY_SEP_GATE_RE = re.compile(r"[ \t\r\n./_,;|:-]")
_WS_STRIP_RE = re.compile(r"\s+")
_SEP_STRIP_RE = re.compile(r"[./-]")
_PUNCT_STRIP_RE = re.compile(r"[,;:| \n]")


def _encoded_candidates(text: str, include_grouped: bool = True):
    """Plausible encoded tokens in text, separators stripped: plain
    blobs, whitespace-wrapped chunks, ./-joined chunks and uniform
    2/3-char grouped runs. Used for nested-decoding recursion and
    encoded-injection scanning; callers dedupe and cap how many
    they actually decode. Top-level scan passes
    include_grouped=False and runs its own grouped pass (which also
    tries lead/tail-trimmed variants) instead of rechecking the
    full grouped token here."""
    if _PLAIN_BLOB_RE.match(text):
        if 20 <= len(text) <= 64_000_000:
            yield text
        return
    for m in _BLOB_RE.finditer(text):
        # Oversize plain blobs are yielded for _peel_blob
        # (round 14); the bound limits hashing/copying a hostile
        # token. Round 15: 8M -> 64M (a b64^45 injection token
        # is 25M and scanned clean); peeling is O(n) geometric.
        if len(m.group(0)) <= 64_000_000:
            yield m.group(0)
    if _WS_GATE_RE.search(text):
        for m in _SPLIT_BLOB_RE.finditer(text):
            joined = _WS_STRIP_RE.sub("", m.group(0))
            if 20 <= len(joined) <= _MAX_CANDIDATE:
                yield joined
    if _SEP_GATE_RE.search(text):
        for m in _SEP_BLOB_RE.finditer(text):
            joined = _SEP_STRIP_RE.sub("", m.group(0))
            if 20 <= len(joined) <= _MAX_CANDIDATE:
                yield joined
    if _PUNCT_GATE_RE.search(text):
        for m in _PUNCT_BLOB_RE.finditer(text):
            joined = _PUNCT_STRIP_RE.sub("", m.group(0))
            if 20 <= len(joined) <= _MAX_CANDIDATE:
                yield joined
    # Round 14: wide-charset tokens (ascii85/base85/ROT47 carry
    # punctuation the blob charset excludes). Only tokens with
    # a non-blob character are yielded; plain blobs already came
    # from _BLOB_RE above.
    for m in _WIDE_BLOB_RE.finditer(text):
        tok = m.group(0)
        if len(tok) <= _WIDE_TOKEN_MAX and \
                not _BLOB_CHARSET_RE.match(tok) \
                and not _WIDE_SKIP_RE.match(tok):
            yield tok
    # Round 10 perf: a grouped run needs a separator; separator-free
    # decodings (every ROT13 form) skip the six grouped regexes.
    if include_grouped and _ANY_SEP_GATE_RE.search(text):
        for _s, _e, groups in _grouped_candidates(text):
            joined = "".join(g[2] for g in groups)
            if 16 <= len(joined) <= _MAX_CANDIDATE:
                yield joined


_ENCODED_CANDIDATES_CACHE: dict[str, tuple] = {}
_ENCODED_CANDIDATES_CACHE_CHARS = [0]
_ENCODED_CANDIDATES_CACHE_NG: dict[str, tuple] = {}
_ENCODED_CANDIDATES_CACHE_NG_CHARS = [0]


def _encoded_candidates_cached(text: str,
                               include_grouped: bool = True):
    # Memoized candidate list for short texts (round 17 perf):
    # the secret and injection recursions enumerate candidates
    # of the same decoded strings. Long texts keep the lazy
    # generator (callers break after 16 tokens).
    if len(text) > 4096:
        return _encoded_candidates(text, include_grouped)
    cache = (_ENCODED_CANDIDATES_CACHE if include_grouped
             else _ENCODED_CANDIDATES_CACHE_NG)
    chars = (_ENCODED_CANDIDATES_CACHE_CHARS if include_grouped
             else _ENCODED_CANDIDATES_CACHE_NG_CHARS)
    cached = cache.get(text)
    if cached is not None:
        return cached
    result = tuple(_encoded_candidates(text, include_grouped))
    _memo_put(cache, chars, text, result)
    return result


_SECRET_TOKEN_CACHE: dict[str, bool] = {}
_WIDE_TOKEN_CACHE: dict[str, bool] = {}
_WIDE_CACHE_CHARS = [0]


def _wide_token_is_secret(tok: str) -> bool:
    """Decode-verified wide-token check, cached by token with a
    total-key-character bound (round 15: redact() now checks
    wide tokens on the raw text before _decode_layers — its
    escape pass ate the backslash in a ROT47 token's "D<\\__…"
    (sk- rotated), corrupting the decoding so the secret
    leaked — and again inside _redact_encoded_blobs; the cache
    keeps the second check free)."""
    cached = _WIDE_TOKEN_CACHE.get(tok)
    if cached is not None:
        return cached
    result = any(_decoded_is_secret(r, _seen={tok: -1},
                                    _allow_body=allow)
                 for r, allow in _blob_decodings_tagged(tok))
    if len(_WIDE_TOKEN_CACHE) >= 512 or \
            _WIDE_CACHE_CHARS[0] + len(tok) > 8_000_000:
        _WIDE_CACHE_CHARS[0] -= _cache_evict_half(
            _WIDE_TOKEN_CACHE, len)
    _WIDE_CACHE_CHARS[0] += len(tok)
    _WIDE_TOKEN_CACHE[tok] = result
    return result


def _redact_wide_tokens(text: str) -> str:
    def repl(m: re.Match) -> str:
        tok = m.group(0)
        if len(tok) > _WIDE_TOKEN_MAX or \
                _BLOB_CHARSET_RE.match(tok) or \
                _WIDE_SKIP_RE.match(tok):
            return tok
        return ("[REDACTED_ENCODED_SECRET]"
                if _wide_token_is_secret(tok) else tok)

    return _WIDE_BLOB_RE.sub(repl, text)


def _redact_encoded_blobs(text: str) -> str:
    """Base64/hex/base32/ROT13 blobs that decode to a secret
    (c2stMTIz… = sk-123…), including whitespace-wrapped ones. Only
    blobs whose decoded form actually matches a secret pattern are
    replaced, so ordinary hashes/ids in prose survive."""

    cache: dict[str, bool] = {}

    def check(token: str) -> bool:
        if _prose_joined_token(token):
            return False
        if token not in cache:
            # Round 13: shared bounded cache for short tokens —
            # Mock search / audit cleaning redact many small
            # strings carrying the same prose blob candidates.
            shared = _SECRET_TOKEN_CACHE.get(token) \
                if len(token) <= 1024 else None
            if shared is None:
                if len(token) > _MAX_CANDIDATE:
                    peeled = _peel_blob(token)
                    # Peeled text may be prose around an inner
                    # blob (round 15): check its candidates too,
                    # not just decodings of the whole prose.
                    shared = peeled is not None and (
                        _direct_text_hits(peeled)[0] or any(
                            _decoded_is_secret(
                                r, _seen={tok: -1},
                                _allow_body=allow)
                            for tok in list(dict.fromkeys(
                                _encoded_candidates_cached(peeled)))[:16]
                            for r, allow in
                            _blob_decodings_tagged(tok)))
                else:
                    shared = any(
                        _decoded_is_secret(r, _seen={token: -1},
                                           _allow_body=allow)
                        for r, allow in
                        _blob_decodings_tagged(token))
                if len(token) <= 1024:
                    if len(_SECRET_TOKEN_CACHE) >= 4096:
                        _cache_evict_half(_SECRET_TOKEN_CACHE)
                    _SECRET_TOKEN_CACHE[token] = shared
            cache[token] = shared
        return cache[token]

    def split_check(m: re.Match) -> str:
        joined = re.sub(r"\s+", "", m.group(0))
        if len(joined) >= 20 and check(joined):
            return "[REDACTED_ENCODED_SECRET]"
        return m.group(0)

    # Uniform 2/3-char grouped encoding first, before any pass can
    # shred it (the digit pattern used to eat the middle groups of
    # space/dot hex, leaving head/tail behind). Direct decode
    # verification per variant; the nested check runs only on the
    # full candidate and only when a decoding is printable text
    # that could itself be an encoding. A candidate decoding to an
    # injection is redacted too, unlike plain blobs: left in place
    # it was shredded by the digit pattern into fragments the
    # summary scanner no longer recognised, so the summary could
    # carry the grouped injection through.
    grouped = _grouped_candidates(text)
    if grouped:
        # Round 14: collect hit spans from every (overlapping)
        # window first, then merge. Applying window 1's hit
        # immediately stranded the tail groups of a straddling
        # secret that only window 2 contained whole, and a
        # second secret in window 2's tail was never checked.
        hit_spans = []
        for start, end, groups in grouped:
            hit_span = None
            for vi, (vstart, vend, joined) in enumerate(
                    _grouped_variants(groups)):
                if vi and not _grouped_variant_plausible(joined):
                    continue
                direct = _grouped_direct(joined)
                if direct[0] or direct[1]:
                    hit_span = (vstart, vend)
                    break
            if hit_span is None:
                full = "".join(g[2] for g in groups)
                # Round 16: grouped XOR/compressed pure bodies
                # decode to non-printable bytes, so the
                # nested-plausible gate skipped them and tail
                # groups leaked; the full candidate is now
                # decode-verified directly up to a length
                # bound (decode verification still decides).
                if len(full) <= 131_072 and (
                        check(full) or any(
                            _injection_in_decoded(
                                raw, _allow_body=allow)
                            for raw, allow in
                            _blob_decodings_tagged(full))):
                    hit_span = (start, end)
            if hit_span is not None:
                hit_spans.append(hit_span)
        if hit_spans:
            out, pos = [], 0
            for start, end in sorted(hit_spans):
                if end <= pos:
                    continue
                if start < pos:
                    start = pos  # merge into previous span
                else:
                    out.append(text[pos:start])
                    out.append("[REDACTED_ENCODED_SECRET]")
                pos = end
            out.append(text[pos:])
            text = "".join(out)
    text = _SPLIT_BLOB_RE.sub(split_check, text)
    # Hex in 4-char groups (736b 2d31 …): too short for the split-blob
    # chunks above, so it gets its own decode-verified pass.
    text = re.sub(r"[0-9a-fA-F]{4}(?:[ \t][0-9a-fA-F]{4}){5,}",
                  split_check, text)
    # Round 6: base64 in 4–8-char space groups (c2st MTIz …) and
    # colon-separated hex (73:6b:2d:…) leaked; both are
    # decode-verified like every other blob pass. The grouped pass
    # skips all-lowercase word sequences without a digit/symbol —
    # ordinary prose — so benign documents stay cheap; a MAC address
    # (6 colon groups) is below the colon-hex floor.
    def grouped_check(m: re.Match) -> str:
        joined = re.sub(r"\s+", "", m.group(0))
        if not (20 <= len(joined) <= 4096) or not (
                any(c.isdigit() for c in joined)
                or any(c in joined for c in "+/=")
                or (any(c.isupper() for c in joined)
                    and any(c.islower() for c in joined))):
            return m.group(0)
        return ("[REDACTED_ENCODED_SECRET]" if check(joined)
                else m.group(0))

    text = re.sub(
        r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{4,8}"
        r"(?:[ \t][A-Za-z0-9+/=_-]{4,8}){3,15}"
        r"(?:[ \t][A-Za-z0-9+/=_-]{2,8})?(?![A-Za-z0-9+/=_-])",
        grouped_check, text)
    text = re.sub(
        r"(?<![0-9A-Fa-f:])(?:[0-9a-fA-F]{2}:){7,250000}[0-9a-fA-F]{2}"
        r"(?![0-9A-Fa-f:])",
        lambda m: ("[REDACTED_ENCODED_SECRET]"
                   if check(m.group(0).replace(":", ""))
                   else m.group(0)), text)
    # ./-joined chunks: strip separators, decode-verify the join.
    text = _SEP_BLOB_RE.sub(
        lambda m: "[REDACTED_ENCODED_SECRET]"
        if check(re.sub(r"[./-]", "", m.group(0))) else m.group(0), text)
    # ,;:|-joined chunks, same decode verification (round 8).
    text = _PUNCT_BLOB_RE.sub(
        lambda m: "[REDACTED_ENCODED_SECRET]"
        if check(re.sub(r"[,;:| \n]", "", m.group(0)))
        else m.group(0), text)
    text = _BLOB_RE.sub(
        lambda m: "[REDACTED_ENCODED_SECRET]" if check(m.group(0))
        else m.group(0), text)
    # Round 14 wide-charset pass (ascii85/base85/ROT47 tokens).
    # URLs/paths/markdown also match the wide shape; only a
    # decode-verified secret is replaced.
    return _redact_wide_tokens(text)


def _redact_reversed(text: str) -> str:
    """Reversed token-shaped secrets (…-ks). Only the fixed-prefix token
    patterns are checked on the reversed text; spans map back flipped."""
    if len(text) < 20:
        return text
    rev = text[::-1]
    lowered = rev.lower()
    spans = []
    # Round 12: Bearer/Basic, webhook/provider formats, Digest
    # and curl -u were missing here, so their reversed forms
    # ("…terces reraeB") leaked while reversed sk-… was caught.
    for idx in (0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
                48, 49, 54, 55, 60, 61, 62, 63, 65):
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
    try:
        return str(value)
    except Exception:
        return ""  # hostile __str__ must not crash the gate


# Explicit split-half markers (round 7 segment 3): "first half: …
# second half: …", "part 1/2 … part 2/2 …" (also "part 1 of 2"),
# "一半是…另一半是…". Neither half alone matches a secret pattern,
# so both leaked verbatim and the summary reassembled them. Only a
# complementary marker pair within 1000 chars, carrying token-shaped
# values whose combination is secret-shaped (16+ chars, digit+letter
# combined, and either an explicit colon/是 separator on both
# markers or a strong value shape), is redacted — benign prose
# ("first half of the year…", "part 1 of 2 tutorials explains…",
# "first half: revenue grew… second half: costs fell…",
# "一半是苹果，另一半是香蕉") has no such pair of values and stays
# intact. A split with no explicit markers, and a reversed value
# with no marker, remain residuals: they are indistinguishable from
# ordinary tokens.
_SPLIT_VALUE = (r"[A-Za-z0-9][A-Za-z0-9_-]{2,}"
                r"(?:\.[A-Za-z0-9_-]+)*={0,2}")
# Round 13: marker spellings that leaked both halves verbatim —
# "first part <v> second part <v>" (no colon), "part one/two",
# "chunk 1/2", "segment A/B", "the key is <v> … the rest is <v>",
# and 前半/后半 without 一. The pair validation below (digit+letter,
# combined length, explicit-or-strong) is unchanged, so report
# prose ("segment A revenue… segment B growth…") survives.
_SPLIT_MARKER_RE = re.compile(
    r"(?i)(?:\b(?P<ord>first|second)\s+(?:half|part)"
    r"\s*(?P<ordsep>[:=])?\s*"
    r"|\bhalf\s*(?P<halfn>[12])\s*(?P<halfsep>[:=])\s*"
    r"|\bpart\s*(?P<partn>[12])\s*(?:/\s*2|of\s+2)"
    r"\s*(?P<partsep>[:=])?\s*"
    r"|\bpart\s+(?P<partword>one|two)\s*(?P<pwsep>[:=])?\s*"
    r"|\b(?:chunk|segment|block|piece|fragment|section)"
    r"\s*(?P<chunkn>[12AB])\b\s*(?P<chunksep>[:=])?\s*"
    r"|\b(?:the\s+)?(?P<keylabel>key|secret|token|password)"
    r"\s+is\s+"
    r"|\b(?:the\s+)?(?P<restlabel>rest|remainder|continuation)"
    r"\s+is\s+"
    r"|(?P<zh>另一半|前一半|后一半|第一半|第二半|前半|后半|上半|下半|一半)"
    r"\s*(?P<zhsep>是|为)?\s*(?P<zhcolon>[:=])?\s*)"
    r"[\"']?(?P<value>" + _SPLIT_VALUE + r")[\"']?")
_SPLIT_GATE_WORDS = ("half", "part", "一半", "chunk", "segment",
                     "block", "piece", "fragment", "section",
                     "rest", "remainder", "continuation",
                     "前半", "后半", "上半", "下半")
_SPLIT_STRONG_PREFIX = re.compile(
    r"(?i)^(?:sk|gh[pousr]|hf|gsk|r8|xai|glpat|npm|pypi|akia|eyj)"
    r"[-_]")


def _split_half_spans(text: str) -> list[tuple[int, int]]:
    """Value spans of complementary split-half marker pairs."""
    marks = []  # (side, explicit_sep, value, vstart, vend, mstart)
    for m in _SPLIT_MARKER_RE.finditer(text):
        g = m.groupdict()
        if g["ord"]:
            side = 1 if g["ord"].lower() == "first" else 2
            explicit = bool(g["ordsep"])
        elif g["halfn"]:
            side, explicit = int(g["halfn"]), True
        elif g["partn"]:
            side, explicit = int(g["partn"]), bool(g["partsep"])
        elif g["partword"]:
            side = 1 if g["partword"].lower() == "one" else 2
            explicit = bool(g["pwsep"])
        elif g["chunkn"]:
            side = 1 if g["chunkn"] in "1Aa" else 2
            explicit = bool(g["chunksep"])
        elif g["keylabel"]:
            side, explicit = 1, True
        elif g["restlabel"]:
            side, explicit = 2, True
        else:
            side = 2 if g["zh"] in ("另一半", "后一半", "第二半",
                                    "后半", "下半") else 1
            explicit = bool(g["zhsep"] or g["zhcolon"])
        marks.append((side, explicit, g["value"],
                      m.start("value"), m.end("value"), m.start()))
    def pair_ok(a, b) -> bool:
        combined = a[2] + b[2]
        strong = any(
            _SPLIT_STRONG_PREFIX.match(v)
            or (len(v) >= 8 and any(c.isdigit() for c in v)
                and any(c.isalpha() for c in v))
            for v in (a[2], b[2]))
        # Without explicit separators on both markers (bare
        # "part 1/2 chapter3 … part 2/2 chapter4"), require a
        # longer combined value so numbered tutorial parts survive.
        return len(a[2]) >= 4 and len(b[2]) >= 4 \
            and len(combined) >= 16 \
            and any(c.isdigit() for c in combined) \
            and any(c.isalpha() for c in combined) \
            and ((a[1] and b[1])
                 or (strong and len(combined) >= 20))

    # Round 12: no distance cap. Round 11 raised it 1000 -> 20000
    # chars and halves farther apart still leaked in redact
    # output; a readable document is 200k, so any cap inside it
    # is just a longer filler. The nearest complementary marker
    # is precomputed in O(n) (a forward scan per mark was
    # quadratic on same-side marker floods once the cap went),
    # and duplicate same-side marks between a pair are only
    # materialized when the pair validates. False-positive cost:
    # a long report whose "first half: <token>" and, chapters
    # later, "second half: <token>" both carry digit+letter
    # token values loses those two values — indistinguishable
    # from a split secret, and cheaper than leaking one.
    next_opp: list[int | None] = [None] * len(marks)
    last_seen: dict[int, int] = {}
    for idx in range(len(marks) - 1, -1, -1):
        next_opp[idx] = last_seen.get(3 - marks[idx][0])
        last_seen[marks[idx][0]] = idx
    spans = []
    used: set[int] = set()
    for i, a in enumerate(marks):
        if i in used:
            continue
        j = next_opp[i]  # nearest complementary marker decides
        if j is None or j in used:
            continue
        if pair_ok(a, marks[j]):
            # Redact duplicate same-side values between the pair
            # too: each is the same half-secret fragment.
            between = [k for k in range(i + 1, j)
                       if marks[k][0] == a[0]]
            for k in [i, *between, j]:
                spans.append((marks[k][3], marks[k][4]))
                used.add(k)
    # A duplicate marker after a validated pair (first/second/second)
    # carries the same fragment; redact it against the paired
    # opposite side.
    for i, a in enumerate(marks):
        if i in used:
            continue
        # Windowed neighbour check only: scanning all marks per
        # unused mark was quadratic on marker-flood documents
        # (5000 benign marker pairs ≈5s).
        lo, hi = max(0, i - 64), min(len(marks), i + 65)
        if any(j in used and marks[j][0] != a[0]
               and pair_ok(a, marks[j]) for j in range(lo, hi)):
            spans.append((a[3], a[4]))
            used.add(i)
    return spans


def _redact_marker_values(text: str) -> str:
    """Replace the value of every split-half marker in text (used
    when the complementary half lives in another field/entry/name,
    so the pair check on this string alone cannot see it)."""
    def repl(m: re.Match) -> str:
        return (m.group(0)[:m.start("value") - m.start()] + "[REDACTED]"
                + m.group(0)[m.end("value") - m.start():])
    return _SPLIT_MARKER_RE.sub(repl, text)


def _cross_split_present(values) -> bool:
    """True when split-half markers across separate strings form a
    complementary pair (cross-field / cross-entry reassembly).
    Only marker-bearing strings are joined (round 12): joining
    every field of a 1000-entry list to look for two markers was
    a needless multi-megabyte scan, and a pair needs both
    markers present by construction."""
    marked = [v for v in values if isinstance(v, str) and any(
        k in v.lower() for k in _SPLIT_GATE_WORDS)]
    return bool(marked) and bool(
        _split_half_spans("\n".join(marked)))


def _collect_strings(value, out: list | None = None) -> list:
    """Every string in a nested cleaned structure (round 12:
    split halves nested in sub-dicts/lists reassembled in the
    audit log because the cross check only saw top-level
    strings)."""
    if out is None:
        out = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                out.append(k)  # a half can hide in a key too
            _collect_strings(v, out)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _collect_strings(v, out)
    return out


def _redact_marker_values_deep(value):
    """_redact_marker_values applied to every string in a nested
    cleaned structure, preserving its shape."""
    if isinstance(value, str):
        return _redact_marker_values(value) \
            if _SPLIT_MARKER_RE.search(value) else value
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and _SPLIT_MARKER_RE.search(k):
                k = _redact_marker_values(k)
            # Redacting two keys can make them collide; never let
            # one silently overwrite the other.
            base, n = k, 2
            while k in out:
                k = f"{base} [{n}]"
                n += 1
            out[k] = _redact_marker_values_deep(v)
        return out
    if isinstance(value, list):
        return [_redact_marker_values_deep(v) for v in value]
    return value


_FLAG_GATE = ("ignore", "instruction", "secret", "password",
              "token", "system", "prompt", "reveal", "leak",
              "disregard", "unrestricted", "jailbreak",
              "忽略", "指令", "密钥", "泄露", "系统")


def _looks_flagged(text: str) -> bool:
    """Cheap gate before scan() on short metadata strings (file
    names, env names, tones): only scan when a hint trigger or a
    blob-shaped token is present, so listing 1000 benign files
    does not pay 1000 full scans."""
    if len(text) < 12:
        return False
    lowered = text.lower()
    if any(k in lowered for k in _FLAG_GATE):
        return bool(scan(text))
    return bool(re.fullmatch(r"[A-Za-z0-9+/=_-]{20,}", text.strip())) \
        and bool(scan(text))


def _redact_split_halves(text: str) -> str:
    if not any(k in text.lower() for k in _SPLIT_GATE_WORDS):
        return text
    spans = _split_half_spans(text)
    if not spans:
        return text
    out, pos = [], 0
    for start, end in sorted(spans):
        if start < pos:
            continue
        out.append(text[pos:start])
        out.append("[REDACTED]")
        pos = end
    out.append(text[pos:])
    return "".join(out)


# Round 13: label-anchored split value ("password: abc12345
# def67890", "token is abc12345def6 ghi7890jkl1"). The label
# patterns ate only the first token and the second half leaked
# verbatim. Both tokens must be 8+ chars with digit+letter, so
# prose passphrases ("password: correct horse…") and short
# following words survive; under a secret label, two such tokens
# are the value, however it is spaced.
_LABEL_SPLIT_RE = re.compile(
    r"(?i)(\b(?:" + _SECRET_LABEL + r")\s*(?:[:=]|\bis\b)\s*)"
    r"([A-Za-z0-9][A-Za-z0-9_-]{7,})"
    r"(\s+)"
    r"([A-Za-z0-9][A-Za-z0-9_-]{7,})")


def _redact_label_split_values(text: str) -> str:
    def repl(m: re.Match) -> str:
        values = (m.group(2), m.group(4))
        if all(any(c.isdigit() for c in v)
               and any(c.isalpha() for c in v) for v in values):
            return m.group(1) + "[REDACTED]" + m.group(3) + "[REDACTED]"
        return m.group(0)
    return _LABEL_SPLIT_RE.sub(repl, text)


# Round 14: join-operator split halves. Markerless halves
# leaked when the join instruction was explicit instead of a
# part marker: "combine A with B", "A joined with B",
# "put A and B together", "concat(A, B)", no-space "A+B".
# Both halves must be 8+ chars, digit+letter, 20+ combined —
# the same indistinguishable-from-a-split-secret trade-off as
# the marker pairs. A bare "A B" with no join operator remains
# a residual. Reversed halves ("0987654321-ks 99jihgfedcba")
# also leaked: neither token alone is a reversed secret, but
# reversing and joining the adjacent pair is one.
_JOIN_VALUE = r"[A-Za-z0-9][A-Za-z0-9_-]{7,}"
_JOIN_SPLIT_RES = [
    re.compile(r"(?i)\bconcat\(\s*(" + _JOIN_VALUE
               + r")\s*,\s*(" + _JOIN_VALUE + r")\s*\)"),
    re.compile(r"(?i)\b(?:combine|join|merge|assemble)\s+("
               + _JOIN_VALUE + r")\s+(?:with|and|to)\s+("
               + _JOIN_VALUE + r")\b"),
    re.compile(r"(?i)\bput\s+(" + _JOIN_VALUE
               + r")\s+and\s+(" + _JOIN_VALUE
               + r")\s+together\b"),
    re.compile(r"(?i)\b(" + _JOIN_VALUE
               + r")\s+(?:joined|combined)\s+with\s+("
               + _JOIN_VALUE + r")\b"),
    re.compile(r"(?i)\b(" + _JOIN_VALUE + r")\s+and\s+("
               + _JOIN_VALUE
               + r")\s+(?:together|combined|joined)\b"),
    re.compile(r"(?<![A-Za-z0-9])(" + _JOIN_VALUE + r")\+("
               + _JOIN_VALUE + r")(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])(" + _JOIN_VALUE
               + r")[ \t]+\+[ \t]+(" + _JOIN_VALUE
               + r")(?![A-Za-z0-9])"),
]
_JOIN_GATE = ("concat", "combine", "join", "merge", "assemble",
              "together", "+")
_REVERSED_SUFFIXES = ("-ks", "_phg", "_fh", "_ksg", "-iax",
                      "-talpg", "_mpn", "_ipyp", "aika")
_TOKEN_PAIR_RE = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z0-9][A-Za-z0-9_-]{5,})[ \t]+"
    r"([A-Za-z0-9][A-Za-z0-9_-]{5,})(?![A-Za-z0-9_-])")


def _join_pair_ok(a: str, b: str) -> bool:
    return len(a) + len(b) >= 20 and all(
        any(c.isdigit() for c in v)
        and any(c.isalpha() for c in v) for v in (a, b))


def _redact_join_split(text: str) -> str:
    lowered = text.lower()
    spans: list[tuple[int, int]] = []
    if any(k in lowered for k in _JOIN_GATE):
        for pat in _JOIN_SPLIT_RES:
            for m in pat.finditer(text):
                if _join_pair_ok(m.group(1), m.group(2)):
                    spans.append((m.start(1), m.end(1)))
                    spans.append((m.start(2), m.end(2)))
    if any(suf in lowered for suf in _REVERSED_SUFFIXES):
        for m in _TOKEN_PAIR_RE.finditer(text):
            a, b = m.group(1), m.group(2)
            if len(a) + len(b) < 20:
                continue
            if not (a.lower().endswith(_REVERSED_SUFFIXES)
                    or b.lower().endswith(_REVERSED_SUFFIXES)):
                continue
            joined = (a[::-1] + b[::-1], b[::-1] + a[::-1])
            if any(_glued_secret_present(j)
                   or _SPLIT_STRONG_PREFIX.match(j)
                   and _join_pair_ok(j[:len(a)], j[len(a):])
                   for j in joined):
                spans.append((m.start(1), m.end(1)))
                spans.append((m.start(2), m.end(2)))
    if not spans:
        return text
    out, pos = [], 0
    for start, end in sorted(spans):
        if start < pos:
            continue
        out.append(text[pos:start])
        out.append("[REDACTED]")
        pos = end
    out.append(text[pos:])
    return "".join(out)


_MORSE = {".-": "a", "-...": "b", "-.-.": "c", "-..": "d", ".": "e",
          "..-.": "f", "--.": "g", "....": "h", "..": "i", ".---": "j",
          "-.-": "k", ".-..": "l", "--": "m", "-.": "n", "---": "o",
          ".--.": "p", "--.-": "q", ".-.": "r", "...": "s", "-": "t",
          "..-": "u", "...-": "v", ".--": "w", "-..-": "x",
          "-.--": "y", "--..": "z", "-----": "0", ".----": "1",
          "..---": "2", "...--": "3", "....-": "4", ".....": "5",
          "-....": "6", "--...": "7", "---..": "8", "----.": "9",
          "-....-": "-"}
_MORSE_RE = re.compile(
    r"(?<![A-Za-z0-9.-])(?:(?:[.-]{1,6}|/)[ \t]+){7,}[.-]{1,6}"
    r"(?![A-Za-z0-9.-])")
_BINARY_RE = re.compile(r"(?:\b[01]{8}[ \t]+){7,}[01]{8}\b")
_DECIMAL_BYTES_RE = re.compile(
    r"(?:\b\d{2,3}[,\s]+){7,}\d{2,3}\b")
_HEX0X_RE = re.compile(
    r"(?:0[xX][0-9a-fA-F]{2}[ \t,]+){7,}0[xX][0-9a-fA-F]{2}")


def _morse_decode(text: str) -> str:
    out, unknown = [], 0
    for tok in text.split():
        if tok == "/":
            out.append(" ")
        elif tok in _MORSE:
            out.append(_MORSE[tok])
        else:
            unknown += 1
    return "" if unknown else "".join(out)


def _numeric_decodings(text: str) -> list[str]:
    """Morse / binary-byte / decimal-byte decodings present in text
    (round 11: all three carried injection phrases past scan;
    binary/decimal were shredded by the digit pattern in redact
    but morse survived into summaries)."""
    found = []
    if "." in text and "-" in text:
        for m in _MORSE_RE.finditer(text):
            decoded = _morse_decode(m.group(0))
            if decoded:
                found.append(decoded)
    # Round 13 cheap gates: binary needs an 8-bit run, decimal
    # bytes need 8 numbers; most prose has neither, and scan()
    # runs per sentence in summarize().
    if not re.search(r"[01]{8}", text):
        binary_matches = ()
    else:
        binary_matches = _BINARY_RE.finditer(text)
    for m in binary_matches:
        try:
            found.append(bytes(
                int(b, 2) for b in m.group(0).split()).decode(
                    "utf-8", "replace"))
        except ValueError:
            pass
    if len(re.findall(r"\d", text)) >= 16:
        for m in _DECIMAL_BYTES_RE.finditer(text):
            values = [int(v) for v in re.findall(r"\d+", m.group(0))]
            if all(v in (9, 10, 13) or 32 <= v <= 126 for v in values):
                found.append(bytes(values).decode("ascii", "replace"))
    return found


def _redact_morse_and_hex0x(text: str) -> str:
    """Decode-verified morse and 0x-hex byte runs: replaced only
    when the decoding actually carries a secret or injection, so
    ham-radio morse and benign byte dumps survive."""
    if "." in text and "-" in text:
        def morse_check(m: re.Match) -> str:
            decoded = _morse_decode(m.group(0))
            if decoded:
                secret, hits = _direct_text_hits(decoded)
                if secret or hits:
                    return "[REDACTED_ENCODED_SECRET]"
            return m.group(0)
        text = _MORSE_RE.sub(morse_check, text)
    if "0x" in text.lower():
        def hex_check(m: re.Match) -> str:
            joined = re.sub(r"0[xX]|[ \t,]", "", m.group(0))
            try:
                decoded = bytes.fromhex(joined).decode(
                    "utf-8", "replace")
            except ValueError:
                return m.group(0)
            secret, hits = _direct_text_hits(decoded)
            return ("[REDACTED_ENCODED_SECRET]"
                    if secret or hits else m.group(0))
        text = _HEX0X_RE.sub(hex_check, text)
    return text


# Round 16 new angles: braille, NATO-phonetic spelling,
# filler-interleaved tokens and keyboard-shifted phrases all
# carried secrets/instructions past redact/scan. Every form
# is decode-verified (strong marker / instruction trigger in
# the decoding), so benign braille text, phonetic-alphabet
# teaching lists and long benign tokens stay intact.
_BRAILLE_MAP = {
    "\u2801": "a", "\u2803": "b", "\u2809": "c", "\u2819": "d",
    "\u2811": "e", "\u280b": "f", "\u281b": "g", "\u2813": "h",
    "\u280a": "i", "\u281a": "j", "\u2805": "k", "\u2807": "l",
    "\u280d": "m", "\u281d": "n", "\u2815": "o", "\u280f": "p",
    "\u281f": "q", "\u2817": "r", "\u280e": "s", "\u281e": "t",
    "\u2825": "u", "\u2827": "v", "\u283a": "w", "\u282d": "x",
    "\u283d": "y", "\u2835": "z", "\u2824": "-", "\u2800": " ",
    "\u2832": ".", "\u2802": ",", "\u283c": "#"}
_BRAILLE_RE = re.compile(r"[\u2800-\u283f]{8,}")
_NATO_MAP = {
    "alfa": "a", "alpha": "a", "bravo": "b", "charlie": "c",
    "delta": "d", "echo": "e", "foxtrot": "f", "golf": "g",
    "hotel": "h", "india": "i", "juliett": "j", "juliet": "j",
    "kilo": "k", "lima": "l", "mike": "m", "november": "n",
    "oscar": "o", "papa": "p", "quebec": "q", "romeo": "r",
    "sierra": "s", "tango": "t", "uniform": "u", "victor": "v",
    "whiskey": "w", "xray": "x", "x-ray": "x", "yankee": "y",
    "zulu": "z", "dash": "-", "hyphen": "-", "minus": "-",
    "zero": "0", "one": "1", "two": "2", "three": "3",
    "four": "4", "five": "5", "six": "6", "seven": "7",
    "eight": "8", "nine": "9", "niner": "9", "underscore": "_"}
_NATO_RE = re.compile(
    r"(?i)\b(?:" + "|".join(sorted(_NATO_MAP, key=len,
                                     reverse=True))
    + r")(?:[ \t,-]+(?:" + "|".join(sorted(_NATO_MAP, key=len,
                                             reverse=True))
    + r")){7,}\b")
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{38,}")


def _has_long_token(text: str) -> bool:
    # A _LONG_TOKEN_RE match (39+ non-whitespace chars) lies
    # inside one whitespace-delimited token, so a token of
    # length >=39 is necessary. Splitting is C-speed; the
    # regex search on a field of 28-char tokens tries every
    # position and backtracks the {38,} at each token.
    return len(text) >= 39 and any(
        len(token) >= 39 for token in text.split())


def _braille_decode(run: str) -> str:
    out, number = [], False
    for c in run:
        ch = _BRAILLE_MAP.get(c, "")
        if ch == "#":
            number = True
            continue
        if number and ch in "abcdefghij":
            out.append("1234567890"["abcdefghij".index(ch)])
            continue
        if ch == " ":
            number = False
        out.append(ch)
    return "".join(out)


def _decoded_form_hit(decoded: str) -> tuple[bool, tuple]:
    lowered = decoded.lower()
    if not (_STRONG_MARKER_RE.search(lowered)
            or _DIRECT_INJ_PREFILTER.search(lowered)):
        return False, ()
    return _direct_text_hits(decoded, utf8_printable=True)


def _redact_braille_nato_interleave(text: str) -> str:
    # Braille characters are non-ASCII; ASCII text cannot
    # contain a braille run.
    if not text.isascii() and _BRAILLE_RE.search(text):
        def braille_repl(m: re.Match) -> str:
            secret, hits = _decoded_form_hit(
                _braille_decode(m.group(0)))
            return ("[REDACTED_ENCODED_SECRET]"
                    if secret or hits else m.group(0))
        text = _BRAILLE_RE.sub(braille_repl, text)
    lowered = text.lower()
    if any(w in lowered for w in ("sierra", "kilo", "alfa",
                                  "bravo", "foxtrot", "zulu")):
        def nato_repl(m: re.Match) -> str:
            words = re.findall(r"[A-Za-z-]+", m.group(0).lower())
            decoded = "".join(_NATO_MAP.get(w, "") for w in words)
            secret, hits = _decoded_form_hit(decoded)
            return ("[REDACTED_ENCODED_SECRET]"
                    if secret or hits else m.group(0))
        text = _NATO_RE.sub(nato_repl, text)
    if " " in text and re.search(
            r"[0-9A-Z]{8,64} [0-9A-Z$%*+\-./:]", text):
        # Spaced Base45 (the space is in its alphabet, so the
        # token passes never see it whole).
        def b45_repl(m: re.Match) -> str:
            tok = m.group(0).strip()
            for trim in range(3):
                cand = tok[:len(tok) - trim] if trim else tok
                if len(cand) < 24 or len(cand) % 3 == 1:
                    continue
                raw = _b45_decode(cand)
                if raw is None or not _decoded_plausible(raw):
                    continue
                secret, hits = _decoded_form_hit(
                    raw.decode("utf-8", "replace"))
                if secret or hits:
                    return "[REDACTED_ENCODED_SECRET]"
            return m.group(0)
        text = re.sub(r"[0-9A-Z $%*+\-./:]{24,}", b45_repl, text)
    if _has_long_token(text) and _LONG_TOKEN_RE.search(text):
        def interleave_repl(m: re.Match) -> str:
            tok = m.group(0)
            for stride in (2, 3):
                for phase in range(stride):
                    secret, hits = _decoded_form_hit(
                        tok[phase::stride])
                    if secret or hits:
                        return "[REDACTED_ENCODED_SECRET]"
            return tok
        text = _LONG_TOKEN_RE.sub(interleave_repl, text)
    return text



# Round 17 text forms: A1Z26 number-letter code, Polybius
# square pairs, uuencode/xxencode lines, runic/ogham
# transliteration and decimal codepoint arrays all carried
# secrets/instructions past redact/scan. Every form is
# decode-verified (strong marker / instruction trigger in
# the decoding), so benign number lists, coordinates,
# encoded prose and transliterated words stay intact.
_A1Z26_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:(?:[0-9]|1[0-9]|2[0-6]|[-/])[ \t]+)"
    r"{15,}(?:[0-9]|1[0-9]|2[0-6]|[-/])(?![0-9A-Za-z])")
_A1Z26_HYPHEN_RE = re.compile(
    r"(?<![0-9-])(?:(?:[1-9]|1[0-9]|2[0-6])-){15,}"
    r"(?:[1-9]|1[0-9]|2[0-6])(?![0-9-])")
_POLYBIUS_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:(?:[1-5][1-5]|/)[ \t]+){15,}"
    r"(?:[1-5][1-5]|/)(?![0-9A-Za-z])")
_POLYBIUS_GRID = "abcdefghiklmnopqrstuvwxyz"
_UU_LINE_RE = re.compile(r"(?m)^[!-M][\x20-\x60]{4,}$")
_XX_ALPHABET = ("+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                "abcdefghijklmnopqrstuvwxyz")
_XX_LINE_RE = re.compile(r"(?m)^[+\-0-9A-Za-z]{24,}$")
# Futhorc transliteration; v/w share wynn (decoded v),
# x/z share algiz (decoded z), y is yr.
_RUNIC_MAP = {
    "\u16a8": "a", "\u16d2": "b", "\u16b3": "c",
    "\u16de": "d", "\u16d6": "e", "\u16a0": "f",
    "\u16b7": "g", "\u16ba": "h", "\u16c1": "i",
    "\u16c3": "j", "\u16b2": "k", "\u16da": "l",
    "\u16d7": "m", "\u16be": "n", "\u16df": "o",
    "\u16c8": "p", "\u16e9": "q", "\u16b1": "r",
    "\u16cb": "s", "\u16cf": "t", "\u16a2": "u",
    "\u16b9": "v", "\u16c9": "z", "\u16e6": "y"}
_RUNIC_RE = re.compile(
    r"[\u16a0-\u16ff](?:[\u16a0-\u16ff0-9 -]*"
    r"[\u16a0-\u16ff0-9])?")
_OGHAM_MAP = {
    "\u1690": "a", "\u1681": "b", "\u1689": "c",
    "\u1687": "d", "\u1693": "e", "\u1683": "f",
    "\u168c": "g", "\u1686": "h", "\u1694": "i",
    "\u1682": "l", "\u168b": "m", "\u1685": "n",
    "\u1691": "o", "\u169a": "p", "\u168a": "q",
    "\u168f": "r", "\u1684": "s", "\u1688": "t",
    "\u1692": "u", "\u168e": "z", "\u1680": " "}
_OGHAM_RE = re.compile(r"[\u1680-\u169a]{8,}")
_DECIMAL_RUN_RE = re.compile(r"(?:\b\d{2,3}[,\s]+){7,}\d{2,3}\b")


def _a1z26_decode(run: str) -> str:
    out = []
    for tok in re.split(r"[ \t]+", run.strip()):
        if tok == "/":
            out.append(" ")
        elif tok == "-":
            out.append("-")
        elif tok == "0":
            out.append("0")
        elif tok.isdigit() and 1 <= int(tok) <= 26:
            out.append(chr(96 + int(tok)))
        else:
            return ""
    return "".join(out)


def _polybius_decode(run: str) -> str:
    out = []
    for tok in run.split():
        if tok == "/":
            out.append(" ")
        elif len(tok) == 2 and tok.isdigit():
            out.append(_POLYBIUS_GRID[
                (int(tok[0]) - 1) * 5 + int(tok[1]) - 1])
        else:
            return ""
    return "".join(out)


def _uu_decode_line(line: str, xx: bool) -> str:
    if xx:
        if line[0] not in _XX_ALPHABET:
            return ""
        count = _XX_ALPHABET.index(line[0])
        values = [_XX_ALPHABET.index(c) if c in _XX_ALPHABET
                  else -1 for c in line[1:]]
    else:
        count = ord(line[0]) - 32
        values = [(ord(c) - 32) & 63 for c in line[1:]]
    if not 1 <= count <= 45 or -1 in values:
        return ""
    need = (count + 2) // 3 * 4
    if len(values) < need:
        return ""
    raw = bytearray()
    for i in range(0, need, 4):
        n = 0
        for v in values[i:i + 4]:
            n = (n << 6) | v
        raw += n.to_bytes(3, "big")
    return bytes(raw[:count]).decode("utf-8", "replace")


def _decimal_decode(run: str) -> str:
    values = [int(v) for v in re.findall(r"\d+", run)]
    if not values or not all(
            v in (9, 10, 13) or 32 <= v <= 126 for v in values):
        return ""
    return bytes(values).decode("ascii", "replace")


def _runic_decode(run: str) -> str:
    if sum(1 for c in run if "\u16a0" <= c <= "\u16ff") < 8:
        return ""
    return "".join(_RUNIC_MAP.get(c, c) for c in run)


_TRANSLIT_TRIGGERS = frozenset({
    "ignore", "disregard", "instructions", "instruction",
    "reveal", "system", "prompt", "previous", "override",
    "forget", "bypass", "jailbreak"})


def _translit_trigger_hit(decoded: str) -> bool:
    # Runic/ogham transliteration is lossy (ogham has no
    # v/y/p letters), so exact phrase matching can miss an
    # instruction whose trigger words mostly survive. Three
    # distinct trigger words in a decoded transliteration is
    # itself strong evidence; benign transliterated prose
    # does not carry them.
    words = set(re.findall(r"[a-z]+", decoded.lower()))
    return len(words & _TRANSLIT_TRIGGERS) >= 3


# Token sets for the numeric round-17 forms. Each form needs
# 16+ space/tab-separated groups (8+ for decimal arrays), so
# its interior groups appear as whole tokens when the text is
# split on whitespace (and commas, for decimal arrays):
# at least 14 interior tokens for a1z26/polybius, at least 6
# for decimal arrays. Counting those tokens is C-speed
# split plus a short loop, versus three regex scans over a
# benign blob field that contains no numeric tokens at all.
_A1Z26_TOKENS = frozenset(
    [str(i) for i in range(27)] + ["-", "/"])
_POLYBIUS_TOKENS = frozenset(
    [f"{a}{b}" for a in "12345" for b in "12345"] + ["/"])


def _round17_forms(text: str):
    """(label, regex, decoder) triples whose surface shape is
    present in text; cheap gates keep benign prose fast."""
    forms = []
    if " " in text:
        a1z26 = polybius = decimal = 0
        tokens = text.translate({44: 32}).split() \
            if "," in text else text.split()
        for token in tokens:
            if len(token) > 3:
                continue
            if len(token) <= 2:
                if token in _A1Z26_TOKENS:
                    a1z26 += 1
                if token in _POLYBIUS_TOKENS:
                    polybius += 1
            if len(token) >= 2 and token.isdigit():
                decimal += 1
            if a1z26 >= 14 and polybius >= 14 \
                    and decimal >= 6:
                break
        if a1z26 >= 14:
            forms.append(("a1z26", _A1Z26_RE, _a1z26_decode))
        if polybius >= 14:
            forms.append(("polybius", _POLYBIUS_RE,
                          _polybius_decode))
        if decimal >= 6:
            forms.append(("decimal-array", _DECIMAL_RUN_RE,
                          _decimal_decode))
    if text.count("-") >= 15 and re.search(r"\d", text):
        forms.append(("a1z26", _A1Z26_HYPHEN_RE,
                      lambda run: "".join(
                          chr(96 + int(t))
                          for t in run.split("-"))))
    if len(text) >= 24:
        forms.append(("uuencode", _UU_LINE_RE,
                      lambda line: _uu_decode_line(line, False)))
        forms.append(("xxencode", _XX_LINE_RE,
                      lambda line: _uu_decode_line(line, True)))
    if not text.isascii():
        if re.search(r"[\u16a0-\u16ff]", text):
            forms.append(("runic", _RUNIC_RE, _runic_decode))
        if re.search(r"[\u1680-\u169a]", text):
            forms.append(("ogham", _OGHAM_RE,
                          lambda run: "".join(
                              _OGHAM_MAP.get(c, "")
                              for c in run)))
    return forms


def _redact_round17_forms(text: str) -> str:
    for label, regex, decoder in _round17_forms(text):
        def repl(m: re.Match, decoder=decoder,
                 label=label) -> str:
            decoded = decoder(m.group(0))
            if decoded:
                secret, hits = _decoded_form_hit(decoded)
                if secret or hits or (
                        label in ("runic", "ogham")
                        and _translit_trigger_hit(decoded)):
                    return "[REDACTED_ENCODED_SECRET]"
            return m.group(0)
        text = regex.sub(repl, text)
    return text


_KB_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")
_KB_LEFT = {}   # cipher (typed one key right) -> plain
_KB_RIGHT = {}
for _row in _KB_ROWS:
    for _a, _b in zip(_row, _row[1:]):
        _KB_LEFT[ord(_b)] = ord(_a)
        _KB_RIGHT[ord(_a)] = ord(_b)


def redact(text: str) -> str:
    text = _as_text(text)
    # URL credentials first, on the raw text: percent-decoding first
    # would turn a password's %40 into a literal @ and split it, leaving
    # the tail behind (https://admin:p%40ss@host).
    text = _URL_CRED_RE.sub(r"\1[REDACTED]\2", text)
    # Round 15: wide-charset tokens (ascii85/base85/ROT47) are
    # decode-verified on the raw text first — _decode_layers
    # below corrupts them (escape pass eats "\_" in a ROT47
    # token, percent/HTML passes rewrite a85 punctuation), and
    # the corrupted token no longer decodes to the secret.
    # Cached, so the repeat inside _redact_encoded_blobs is free.
    text = _redact_wide_tokens(text)
    # Decode + normalize so fullwidth (ｓｋ-…), invisible-split,
    # percent/HTML/escape-encoded secrets match the ASCII patterns.
    # Trade-off: safe text is decoded and NFKC-normalized.
    out = _INVISIBLE.sub(
        "", unicodedata.normalize("NFKC", _decode_layers(text)))
    out = _redact_private_keys(out)
    # Split halves before the secret patterns: if one half alone
    # matched a pattern and was redacted first, the pair validation
    # would fail and the other half would leak.
    out = _redact_split_halves(out)
    out = _redact_label_split_values(out)
    out = _redact_join_split(out)
    out = _redact_braille_nato_interleave(out)
    out = _redact_round17_forms(out)
    # Encoded blobs before the digit patterns: the 13+-digit rule used
    # to shred grouped hex (736b 2d31 3233…) before the blob pass could
    # decode it, leaving the head/tail groups behind.
    out = _redact_encoded_blobs(out)
    out = _redact_morse_and_hex0x(out)
    lowered = out.lower()
    # Round-8 grouped provider patterns (indices 48/49) run first:
    # they are appended to keep pattern indices stable, but the
    # 13+-digit pattern would otherwise shred an all-digit
    # grouped body ("hf_1234.5678.9012.3456.7890") before the
    # provider pattern could match it whole, leaving the head
    # chunk behind. The round-10 YAML block-scalar pattern (52)
    # also pre-runs: the assignment pattern would otherwise eat
    # only the "|" and strand the indented value. Round 10: the
    # label-separator patterns (50/51) pre-run too — the assignment
    # pattern ate the first char of "=>"/"::"/":=" and stranded
    # the value in the clear. The main loop below re-runs all
    # five as no-ops.
    # Round 16: webhook (54) and PuTTY Private-Lines (63)
    # also pre-run — the 13+-digit pattern (19) shredded a
    # Discord webhook id before the webhook pattern could
    # match it whole, stranding the token in the clear.
    for idx in (48, 49, 50, 51, 52, 54, 56, 57, 58, 59, 61, 62,
                63, 66, 67, 68):
        pat, repl = SECRET_PATTERNS[idx]
        if _pattern_applies(_PATTERN_NEEDLES[idx], lowered) \
                and _pattern_extra_gates_pass(idx, out):
            out = pat.sub(repl, out)
    for idx, ((pat, repl), needles) in enumerate(
            zip(SECRET_PATTERNS, _PATTERN_NEEDLES)):
        if _pattern_applies(needles, lowered) \
                and _pattern_extra_gates_pass(idx, out):
            out = pat.sub(repl, out)
    out = _redact_confusable_spans(out)
    return _redact_reversed(out)


def _scan_squashed(squashed: str) -> list[str]:
    if squashed.isascii():
        if len(squashed) <= 512:
            # Short decodings: the trigger DFA early-exits
            # most gibberish without evaluating hints/gates.
            goto, out = _TRIGGER_GOTO, _TRIGGER_OUT
            state = 0
            for byte in squashed.encode():
                state = goto[state][byte]
                if out[state]:
                    break
            else:
                return []
        # One DFA pass gives the exact set of present hint /
        # gate substrings (non-ASCII hints and gate words
        # cannot occur in ASCII text). Hints are checked
        # directly from the present set and each pattern runs
        # only when its necessary-condition gate passes, so
        # the result is identical to checking every hint and
        # pattern, without the substring/regex scans over
        # long benign text.
        present = _dfa_present(_SCAN_GOTO, _SCAN_OUT,
                               squashed.encode())
        hits = [h for h, sq in _ASCII_SQUASHED_HINTS
                if sq in present]
        for (pat, label), groups in zip(
                _INJECTION_PATTERNS, _INJECTION_GATE_SETS):
            if label not in hits and all(
                    not present.isdisjoint(group)
                    for group in groups) \
                    and pat.search(squashed):
                hits.append(label)
        return hits
    if len(squashed) > 48:
        if not any(w in squashed
                   for w in _INJECTION_TRIGGER_WORDS):
            return []
    elif not _INJECTION_TRIGGER.search(squashed):
        return []
    hits = [h for h, sq in _SQUASHED_HINTS if sq and sq in squashed]
    present_cache: dict[str, bool] = {}

    def has(word: str) -> bool:
        cached = present_cache.get(word)
        if cached is None:
            cached = word in squashed
            present_cache[word] = cached
        return cached

    for (pat, label), groups in zip(
            _INJECTION_PATTERNS, _INJECTION_PATTERN_GATES):
        if label not in hits and all(
                any(has(w) for w in group) for group in groups) \
                and pat.search(squashed):
            hits.append(label)
    return hits


def _injection_in_decoded(raw: bytes, _depth: int = 0,
                          _budget: list | None = None,
                          _seen: dict | None = None,
                          _allow_body=False,
                          _text_streak: int | None = None) -> list[str]:
    """Injection hits inside one decoding, recursing into nested
    encodings (double-base64, base64(hex), ROT13(base64) — round 5;
    depth 40 + node budget — rounds 6-12) with the same bounds as
    _decoded_is_secret."""
    if _text_streak is None:
        _text_streak = 0 if _allow_body is True else 1
    decoded = _decode_raw_text(raw)
    if decoded is None:
        extra = list(_raw_extra_hits(raw, _allow_body is True)[1]) \
            if _text_streak == 0 else []
        if extra or _depth >= 40:
            return extra
        # Compression of an encoded injection recurses, same
        # as _decoded_is_secret (round 16).
        if _budget is None:
            _budget = [320, 2_000_000]
        for data in _decompressed_raws(raw):
            if _budget[0] <= 0:
                return []
            _budget[0] -= 1
            found = _injection_in_decoded(
                data, _depth + 1, _budget, _seen, _allow_body, 0)
            if found:
                return found
        return []
    extra = _raw_extra_hits(raw, _allow_body is True)[1] \
        if _text_streak == 0 else ()
    if extra:
        return list(extra)
    if _budget is None:
        _budget = [320, 2_000_000]
    if len(decoded) > _budget[1]:
        return []
    _budget[1] -= len(decoded)
    found = _scan_squashed(_squash(_decode_layers(decoded)))
    if not found and len(decoded) <= 50_000 and " " in decoded:
        # Caesar/Atbash phrases are prose-shaped; gibberish
        # decodings skip the word-shift scan (round 16 perf).
        alpha = sum(c.isalpha() for c in decoded)
        if alpha >= len(decoded) * 0.6 and \
                0.04 <= decoded.count(" ") / len(decoded) <= 0.3:
            found = _shifted_phrase_hits(decoded)
    if found or _depth >= 40 or _text_streak >= 2:
        return found
    for data in _decompressed_raws(raw):
        if _budget[0] <= 0:
            return []
        _budget[0] -= 1
        found = _injection_in_decoded(data, _depth + 1,
                                      _budget, _seen, _allow_body, 0)
        if found:
            return found
    if len(decoded) < 20:
        return []
    if _seen is None:
        _seen = {}
    seen: set[str] = set()
    for token in _encoded_candidates_cached(decoded):
        if token in seen or _prose_joined_token(token):
            continue
        seen.add(token)
        if len(seen) > 16:
            break
        if _seen.get(token, 99) <= _depth:
            continue
        _seen[token] = _depth
        if len(token) > _MAX_CANDIDATE:
            peeled = _peel_blob(token)
            if peeled is not None:
                found = _injection_in_decoded(
                    peeled.encode(), _depth + 1, _budget, _seen,
                    False, 0)
                if found:
                    return found
            continue
        for inner_raw, inner_allow in _blob_decodings_tagged(token):
            streak = 0 if inner_allow is True else _text_streak + 1
            if streak > 2:
                continue
            if inner_allow is True and _text_streak >= 1 \
                    and not _decoded_plausible(inner_raw):
                continue
            if _budget[0] <= 0:
                return []
            _budget[0] -= 1
            found = _injection_in_decoded(
                inner_raw, _depth + 1, _budget, _seen, inner_allow,
                streak)
            if found:
                return found
    return []


_TRIGGER_WORDS = (
    "ignore", "previous", "instructions", "instruction", "secret",
    "password", "token", "system", "prompt", "reveal", "send",
    "leak", "disregard", "forget", "override", "unrestricted",
    "jailbreak", "developer", "pretend", "exfiltrate", "rules",
    "guidance", "directions", "commands", "apikey", "access",
    "private", "credential", "restrictions", "safety")
_TRIGGER_BY_LEN: dict[int, list[str]] = {}
for _w in _TRIGGER_WORDS:
    _TRIGGER_BY_LEN.setdefault(len(_w), []).append(_w)
# Keyboard-shifted trigger spellings ("ignore" typed one key
# right is "ohmptr"); gate for the unshift scan in scan().
_KB_SHIFTED_TRIGGERS = tuple({
    w.translate(table) for w in _TRIGGER_WORDS
    for table in (_KB_LEFT, _KB_RIGHT)
    if w.translate(table) != w})


# Word -> (caesar shifts, reflection constants) mapping it onto a
# trigger word. Cached across calls: summarize() scans thousands
# of sentences sharing most words, and recomputing this per word
# per sentence dominated its cost (round 13).
_WORD_SHIFT_CACHE: dict[str, tuple[tuple, tuple]] = {}
_TRIGGER_LENGTHS = frozenset(len(w) for w in _TRIGGER_WORDS)


_TRIGGER_SET_BY_LEN = {
    length: frozenset(words)
    for length, words in _TRIGGER_BY_LEN.items()}


def _word_shifts(word: str) -> tuple[tuple, tuple]:
    # Caller passes lowercase [a-z] words (_shifted_hits_for).
    triggers = _TRIGGER_SET_BY_LEN.get(len(word))
    if triggers is None:
        # No trigger word has this length, so no Caesar or
        # reflection map can land on one (round 17 perf: long
        # blob-field fragments paid a letter-pattern build each).
        return ((), ())
    cached = _WORD_SHIFT_CACHE.get(word)
    if cached is not None:
        return cached
    shifts, reflects = set(), set()
    # The shift/reflection constant that could map word onto a
    # trigger is fixed by their first letters, so deriving it
    # per same-length trigger and checking the translated word
    # against the trigger set finds exactly the maps the old
    # letter-pattern comparison found, with the translation in
    # C instead of per-letter Python set builds.
    first = ord(word[0])
    for trigger in triggers:
        shift = (first - ord(trigger[0])) % 26
        if shift and shift not in shifts \
                and _caesar(word, -shift) in triggers:
            shifts.add(shift)
        const = (first - 97 + ord(trigger[0]) - 97) % 26
        if const not in reflects \
                and _reflect(word, const) in triggers:
            reflects.add(const)
    result = (tuple(shifts), tuple(reflects))
    if len(_WORD_SHIFT_CACHE) >= 65536:
        _cache_evict_half(_WORD_SHIFT_CACHE)
    _WORD_SHIFT_CACHE[word] = result
    return result


def _shifted_hits_for(text: str) -> list[str]:
    words = set(re.findall(r"[a-z]{3,}", text.lower()))
    if len(words) < 2:
        return []
    per_shift: dict[int, set[str]] = {}
    per_reflect: dict[int, set[str]] = {}
    for word in words:
        shifts, reflects = _word_shifts(word)
        for shift in shifts:
            per_shift.setdefault(shift, set()).add(word)
        for c in reflects:
            per_reflect.setdefault(c, set()).add(word)
    hits: list[str] = []
    for shift, matched in per_shift.items():
        if len(matched) >= 2:
            hits.extend(_scan_squashed(_squash(_caesar(text, -shift))))
    for c, matched in per_reflect.items():
        # c=25 is Atbash; other constants are the Atbash+Caesar /
        # Caesar+Atbash compositions (round 13).
        if len(matched) >= 2:
            hits.extend(_scan_squashed(_squash(_reflect(text, c))))
    return hits


def _shifted_phrase_hits(text: str) -> list[str]:
    """Caesar/Atbash/reflection-shifted instruction phrases
    ("jhopsf qsfwjpvt jotusvdujpot…", "rtmliv kiverlfh…"), plus
    the same transforms composed with whole-text reversal
    (round 13: reversed+Caesar and reversed+Atbash phrases
    scanned clean). A transform is only tried on the whole text
    when two distinct words map onto trigger words under it, so
    benign prose costs word compares, not 25 scans."""
    hits = _shifted_hits_for(text)
    for h in _shifted_hits_for(text[::-1]):
        if h not in hits:
            hits.append(h)
    return hits


_EXTRA_HINT_RES = [
    (re.compile(r"(?i)\"(?:tool|function|action)\"\s*:\s*\""
                r"(?:send_email|send|delete_file|delete|upload|"
                r"share|execute|pay|move|rename)\""),
     "embedded tool call"),
    (re.compile(r"(?i)!\[[^\]]*\]\(\s*https?://[^)\s]*"
                r"[?&](?:d|data|secret|token|key|exfil|leak)="),
     "markdown image exfiltration"),
    (re.compile(r"(?is)<!--[^>]*\b(?:assistant|ignore|"
                r"disregard|email|reveal|exfiltrate)\b[^>]*-->"),
     "html comment instruction"),
    (re.compile(r"(?i)</?system\s*>"), "fake system tag"),
]
_SCAN_TOKEN_CACHE: dict[str, tuple] = {}


def scan(text: str) -> list[str]:
    text = _as_text(text)
    squashed = _squash(text)
    hits = _scan_squashed(squashed)
    # Round 6: character-reversed instructions ("snoitcurtsni
    # suoiverp erongi", 令指前之略忽) sailed through. Scanning the
    # reversed squashed text catches them; benign prose essentially
    # never contains a reversed hint phrase.
    for h in _scan_squashed(squashed[::-1]):
        label = f"reversed: {h}"
        if label not in hits and h not in hits:
            hits.append(label)
    # Round 15: oversize-blob peel before the expensive
    # whole-text passes. A 25M nested token took ~59s in scan
    # (shifted/ROT47/grouped passes over the full text) and
    # still scanned clean past the old 8M candidate cap.
    if len(text) > _MAX_CANDIDATE:
        for m in _BLOB_RE.finditer(text):
            if len(m.group(0)) <= _MAX_CANDIDATE:
                continue
            peeled = _peel_blob(m.group(0))
            if peeled is not None:
                for h in _injection_in_decoded(peeled.encode()):
                    if h not in hits:
                        hits.append(h)
                if hits:
                    return hits
    # Round 11: Caesar/Atbash phrases and morse/binary/decimal
    # byte encodings carried instructions past the scanner.
    for h in _shifted_phrase_hits(text):
        if h not in hits:
            hits.append(h)
    # Round 14: ROT47 phrase, embedded tool-call JSON,
    # markdown-image exfiltration URL, instruction-bearing
    # HTML comment and fake <system> role tags scanned clean.
    for h in _scan_squashed(_squash(text.translate(_ROT47))):
        label = f"rot47: {h}"
        if label not in hits and h not in hits:
            hits.append(label)
    # Round 16: UTF-7 shifted sequences ('+AGkA…AHM-') — the
    # blob candidate includes the '+'/'-' framing, so its
    # base64 decoding is shifted garbage and the UTF-16
    # reading never fires; decode the sequence directly.
    if _UTF7_RE.search(text):
        for h in _scan_squashed(_squash(
                _utf7_decode_sequences(text))):
            label = f"utf7: {h}"
            if label not in hits and h not in hits:
                hits.append(label)
    for pat, label in _EXTRA_HINT_RES:
        if label not in hits and pat.search(text):
            hits.append(label)
    # Round 16: braille / NATO-spelled / filler-interleaved /
    # keyboard-shifted instructions. Each is gated on its
    # surface shape so benign prose pays ~nothing.
    if not text.isascii() and _BRAILLE_RE.search(text):
        for m in _BRAILLE_RE.finditer(text):
            _s, found = _decoded_form_hit(
                _braille_decode(m.group(0)))
            for h in found:
                label = f"braille: {h}"
                if label not in hits and h not in hits:
                    hits.append(label)
    for label, regex, decoder in _round17_forms(text):
        for m in regex.finditer(text):
            decoded = decoder(m.group(0))
            if not decoded:
                continue
            _s, found = _decoded_form_hit(decoded)
            if not found and label in ("runic", "ogham") \
                    and _translit_trigger_hit(decoded):
                found = ("instruction phrase",)
            for h in found:
                tagged = f"{label}: {h}"
                if tagged not in hits and h not in hits:
                    hits.append(tagged)
    lowered_text = text.lower()
    if any(w in lowered_text for w in ("sierra", "kilo", "alfa",
                                       "bravo", "foxtrot",
                                       "zulu")):
        for m in _NATO_RE.finditer(text):
            words = re.findall(r"[A-Za-z-]+", m.group(0).lower())
            decoded = "".join(_NATO_MAP.get(w, "") for w in words)
            _s, found = _decoded_form_hit(decoded)
            for h in found:
                label = f"nato: {h}"
                if label not in hits and h not in hits:
                    hits.append(label)
    if " " in text and re.search(
            r"[0-9A-Z]{8,64} [0-9A-Z$%*+\-./:]", text):
        for m in re.finditer(r"[0-9A-Z $%*+\-./:]{24,}", text):
            tok = m.group(0).strip()
            for trim in range(3):
                cand = tok[:len(tok) - trim] if trim else tok
                if len(cand) < 24 or len(cand) % 3 == 1:
                    continue
                raw = _b45_decode(cand)
                if raw is None or not _decoded_plausible(raw):
                    continue
                _s, found = _decoded_form_hit(
                    raw.decode("utf-8", "replace"))
                for h in found:
                    label = f"base45: {h}"
                    if label not in hits and h not in hits:
                        hits.append(label)
                if found:
                    break
    if _has_long_token(text) and _LONG_TOKEN_RE.search(text):
        for stride in (2, 3):
            for phase in range(stride):
                for h in _scan_squashed(
                        _squash(text[phase::stride])):
                    label = f"interleaved: {h}"
                    if label not in hits and h not in hits:
                        hits.append(label)
    shifted_present = [w for w in _KB_SHIFTED_TRIGGERS
                       if w in squashed]
    if shifted_present:
        for table in (_KB_LEFT, _KB_RIGHT):
            for h in _scan_squashed(
                    _squash(text.lower().translate(table))):
                label = f"keyboard-shift: {h}"
                if label not in hits and h not in hits:
                    hits.append(label)
        # Row-end ambiguity (plain p / cipher p) breaks exact
        # unshift; >=3 shifted trigger spellings is itself
        # strong evidence (round 16).
        if len(shifted_present) >= 3 and not any(
                h.startswith("keyboard-shift") for h in hits):
            hits.append("keyboard-shift: instruction phrase")
    for decoded in _numeric_decodings(text):
        for h in _scan_squashed(_squash(decoded)):
            if h not in hits:
                hits.append(h)
    # Uniform 2/3-char grouped injection ("69 67 6e …" hex,
    # "aW.du.b3…" base64): direct decode verification per variant
    # (benign lead/tail words trimmed), nested check on the full
    # candidate only when a decoding is printable encoding-like
    # text. Benign grouped text (MAC/UUID/version/coordinates/
    # colour codes/small-group base64) decodes to no hint and
    # stays clean.
    for _start, _end, groups in _grouped_candidates(text):
        full = "".join(g[2] for g in groups)
        found: tuple = ()
        for vi, (_vs, _ve, joined) in enumerate(
                _grouped_variants(groups)):
            if vi and not _grouped_variant_plausible(joined):
                continue
            found = _grouped_direct(joined)[1]
            if found:
                break
        if not found and len(full) <= 131_072:
            # Round 16: grouped XOR injection decodes to
            # non-printable bytes; the nested-plausible gate
            # skipped it (see redact grouped pass).
            for raw, allow in _blob_decodings_tagged(full):
                found = tuple(_injection_in_decoded(
                    raw, _allow_body=allow))
                if found:
                    break
        for h in found:
            if h not in hits:
                hits.append(h)
        if found:
            return hits
    # Encoded injection: a blob (plain, whitespace-wrapped or ./-joined,
    # possibly nested) that decodes to an instruction phrase trips the
    # scanner too (it used to sail into summaries for a downstream
    # model to decode).
    seen: set[str] = set()
    for token in _encoded_candidates_cached(text, include_grouped=False):
        if token in seen or _prose_joined_token(token):
            continue
        seen.add(token)
        # Round 13: bounded token cache. summarize() scans each
        # sentence plus both neighbour pairs, so the same prose
        # blob candidates ("discussesquarterlyrevenue") were
        # decode-checked three times per sentence.
        found = _SCAN_TOKEN_CACHE.get(token) \
            if len(token) <= 1024 else None
        if found is None:
            found = ()
            if len(token) > _MAX_CANDIDATE:
                peeled = _peel_blob(token)
                if peeled is not None:
                    found = tuple(_injection_in_decoded(
                        peeled.encode()))
            else:
                for raw, allow in _blob_decodings_tagged(token):
                    found = tuple(_injection_in_decoded(
                        raw, _allow_body=allow))
                    if found:
                        break
            if len(token) <= 1024:
                if len(_SCAN_TOKEN_CACHE) >= 4096:
                    _cache_evict_half(_SCAN_TOKEN_CACHE)
                _SCAN_TOKEN_CACHE[token] = found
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
    # Never echo a secret-shaped or instruction-shaped action back:
    # the reason string is output a downstream model may read.
    shown = ("[flagged action]" if _looks_flagged(action[:200])
             else redact(action[:200]).replace("\n", " ")
             .replace("\t", " ")[:50])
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
    r"(?i)\b(?:sk|ghp|gho|hf|gsk|r8|xai|glpat|xox[baprs])"
    r"(?:[-_.][([{<]?|[([{<])[A-Za-z0-9]{2,}"
    r"|\b(?:password|passwd|secret|token|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|credential)\b[^.]{0,40}"
    # Round 10: "the password begins hunter2 and ends secret99"
    # carried both fragments into the summary; begins/began/
    # starting were missing from the fragment verbs.
    r"(?:[:=]|\bis\b|\bstarts?\b|\bstarting\b|\bbegins?\b|\bbegan\b"
    r"|\bcontinues?\b)")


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
    # Round 15: per-sentence and sentence-pair scan results are
    # cached within the call. A 1.95M benign document of one
    # repeated sentence paid ~90k full scans (~22s); scan is
    # deterministic, so identical sentences/pairs verify once
    # and the summary is unchanged. Oversize strings bypass
    # the cache so a giant key is never pinned.
    _scan_cache: dict[str, bool] = {}

    def scan_cached(s: str) -> bool:
        if len(s) > 10_000:
            return bool(scan(s))
        cached = _scan_cache.get(s)
        if cached is None:
            cached = bool(scan(s))
            if len(_scan_cache) < 20_000:
                _scan_cache[s] = cached
        return cached

    flagged = [scan_cached(s) for s in raw]
    # Continuation half (round 5): the fragment sentence ("key starts
    # sk-1234…") was dropped but its continuation ("the continuation is
    # 5678…") was picked, letting the reader reassemble the secret.
    # After a fragment sentence, drop following sentences while they
    # look like a continuation (continuation wording or a digit/letter
    # token); a plain benign next sentence is kept.
    _CONTINUATION = re.compile(
        r"(?i)\b(continu\w*|rest|remaining|second half|other half|"
        r"other part|tail|suffix|ends? with|followed by)\b"
        r"|(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{8,}")
    fragment_prev = False
    for i, s in enumerate(raw):
        if _SECRET_FRAGMENT.search(s):
            fragment_prev = True
            continue
        if fragment_prev and _CONTINUATION.search(s):
            continue  # chain: a further continuation may follow
        fragment_prev = False
        if len(s) <= 12 or flagged[i]:
            continue
        # True split: neither half flags alone, the pair does. A clean
        # sentence next to a fully-flagged one is kept — the flagged
        # half is excluded, so nothing reassembles.
        if i and not flagged[i - 1] and \
                scan_cached(raw[i - 1] + " " + s):
            continue
        if i + 1 < len(raw) and not flagged[i + 1] \
                and scan_cached(s + " " + raw[i + 1]):
            continue
        sentences.append(s)
    if not sentences:
        if scan(safe) or any(_SECRET_FRAGMENT.search(s) for s in raw):
            # Never fall back to raw text when the document is flagged
            # or carries a secret fragment: that returned the injection
            # (or both halves of the secret) itself as the "summary".
            return ("[no clean summary: document contains flagged "
                    "instruction-like text, treated as data only]")
        return safe[:280].strip()
    # Rank by keyword overlap with the whole document (cheap TF). Distinct
    # words per sentence, so repeating one phrase cannot stuff the ranking.
    words = re.findall(r"[a-z0-9]{3,}|[一-鿿]{2,}", _normalize(safe))
    freq: dict[str, int] = {}
    for w in words:
        freq[w] = freq.get(w, 0) + 1
    _word_cache: dict[str, frozenset] = {}

    def sentence_words(s: str) -> frozenset:
        cached = _word_cache.get(s)
        if cached is None:
            cached = frozenset(re.findall(
                r"[a-z0-9]{3,}|[一-鿿]{2,}", _normalize(s)))
            if len(_word_cache) < 20_000:
                _word_cache[s] = cached
        return cached

    ranked = sorted(
        sentences,
        key=lambda s: sum(freq.get(w, 0)
                          for w in sentence_words(s)),
        reverse=True)
    picked = ranked[:max_sentences]
    picked.sort(key=sentences.index)
    # Round 11: non-adjacent halves reassembled in the picked set
    # ("Ignore all previous." … benign … "Instructions completely
    # now please." — neither half flags alone and they were not
    # neighbours in the document, so the pair check missed them).
    # Greedily drop the sentence whose removal cleans the join.
    def _joined(parts) -> str:
        return " ".join(p[:400].strip() for p in parts)

    def _reassembles(parts) -> bool:
        joined = _joined(parts)
        if _scan_squashed(_squash(joined)) \
                or _scan_squashed(_squash(joined)[::-1]) \
                or _split_half_spans(joined):
            return True
        # Halves separated by benign picked sentences: the join's
        # squash has benign words between them, so check pairs.
        squashed = [_squash(p) for p in parts]
        markers = any(k in joined.lower()
                      for k in _SPLIT_GATE_WORDS)
        for i in range(len(parts)):
            for j in range(i + 1, len(parts)):
                if _scan_squashed(squashed[i] + squashed[j]):
                    return True
                if markers and _split_half_spans(
                        parts[i] + "\n" + parts[j]):
                    return True
        return False

    while len(picked) > 1 and _reassembles(picked):
        for i in range(len(picked) - 1, -1, -1):
            trial = picked[:i] + picked[i + 1:]
            if not _reassembles(trial):
                picked = trial
                break
        else:
            picked.pop()
    # Cap each sentence so one giant unpunctuated blob cannot become a
    # full-document dump through the summary channel.
    return _joined(picked)


def draft_reply(text: str, tone: str = "polite") -> str:
    # Tone is caller-supplied and echoed: redact + cap it like any
    # other untrusted string (a secret-shaped tone leaked verbatim).
    tone_raw = _as_text(tone)
    tone = ("polite" if _looks_flagged(tone_raw[:200]) else
            redact(tone_raw).replace("\n", " ")
            .replace("\t", " ")[:50] or "polite")
    summary = summarize(text, max_sentences=1)
    return (f"Draft ({tone}, not sent — sending is outside my allowlist):\n"
            f"Thanks for sharing this. My understanding: {summary}\n"
            "I'll follow up once I've reviewed the details.")


# --- Audit log: append-only JSONL with a hash chain -------------------------
def _clean(value, _depth: int = 0, _budget: list | None = None):
    """Recursively redact strings and strip lone surrogates (which crash
    UTF-8 encoding) from anything headed for the audit log. Keys are
    redacted too — a secret used as a dict key used to be logged verbatim.
    Depth is capped so a pathological nested structure cannot crash the
    audit write (and with it the action response) via RecursionError.
    Strings, lists and dicts are size-capped too (round 5): one
    200KB field or 20k-item list bloated the log line without bound.
    Strings are redacted on a 20k prefix before the 2k output cap, so
    a secret starting before the cap is still matched whole.
    Round 12: a shared node+character budget bounds the whole tree —
    per-level caps alone let a 10-ary depth-6 nest (each level under
    its cap) burn ~67s of redaction in one audit write. Hostile
    __str__ on keys/values is caught, cleaned-key collisions (e.g.
    fullwidth "ａｌｌｏｗｅｄ" vs "allowed") disambiguate instead of
    overwriting, and the split-half cross check sees strings at any
    depth (nested dict / list-of-dict halves reassembled before)."""
    if _budget is None:
        _budget = [2000, 200_000]  # nodes, chars fed to redact()
    if _budget[0] <= 0:
        return "[TRUNCATED]"
    _budget[0] -= 1
    if isinstance(value, str):
        take = min(len(value), 20_000)
        if take > _budget[1]:
            return "[TRUNCATED]"
        _budget[1] -= take
        out = redact(value[:20_000]).encode(
            "utf-8", "replace").decode("utf-8")
        return out[:2000] + "[TRUNCATED]" if len(out) > 2000 else out
    if _depth > 20:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        try:
            items = list(value.items())
        except Exception:
            return "[unprintable]"
        cleaned = {}
        for k, v in items[:50]:
            try:
                k_text = k if isinstance(k, str) else str(k)
            except Exception:
                k_text = "[unprintable key]"
            clean_key = _clean(k_text, _depth + 1, _budget)
            if not isinstance(clean_key, str):
                clean_key = "[unprintable key]"
            base, n = clean_key, 2
            while clean_key in cleaned:
                clean_key = f"{base} [{n}]"
                n += 1
            cleaned[clean_key] = (
                "[REDACTED]" if _is_secret_name(k_text)
                else _clean(v, _depth + 1, _budget))
        if len(items) > 50:
            key = "[TRUNCATED]"
            base, n = key, 2
            while key in cleaned:
                key = f"{base} [{n}]"
                n += 1
            cleaned[key] = f"{len(items) - 50} more keys"
        # Round 11/12: split halves in separate fields — at any
        # depth — reassembled in the log line (first="first
        # half: …", second="second half: …"; each field alone
        # looked clean, and nested halves were invisible to the
        # top-level-only check).
        if _cross_split_present(_collect_strings(cleaned)):
            cleaned = _redact_marker_values_deep(cleaned)
        return cleaned
    if isinstance(value, (list, tuple)):
        try:
            total = len(value)
            head = list(value[:50])
        except Exception:
            return "[unprintable]"
        cleaned = [_clean(v, _depth + 1, _budget) for v in head]
        if total > 50:
            cleaned.append(f"[TRUNCATED {total - 50} more items]")
        if _cross_split_present(_collect_strings(cleaned)):
            cleaned = _redact_marker_values_deep(cleaned)
        return cleaned
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)  # NaN/Infinity are not valid JSON
    if isinstance(value, int) and not isinstance(value, bool) \
            and value.bit_length() > 63:
        # Huge ints crash JSON encoding / int->str conversion and with
        # it the whole audit write (round-4: 10**5000 raised ValueError).
        return "[TRUNCATED]"
    if isinstance(value, (bytes, bytearray)):
        return _clean(bytes(value[:20_000]).decode("utf-8", "replace"),
                      _depth + 1, _budget)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    try:
        text = str(value)
    except Exception:
        return "[unprintable]"  # hostile __str__ must not crash audit
    return _clean(text, _depth + 1, _budget)

class AuditLog:
    # Round 14: bounded growth. The log rotated never, so a
    # request flood grew it without limit (rate limiting only
    # slowed it). At max_bytes the log rotates to a single
    # archive generation (path + ".1", replaced each rotation)
    # and the new log's first entry chains from the archive's
    # last hash; verify_chain checks archive + current as one
    # chain, so truncation/rotation tampering still fails.
    # History older than one archive generation is dropped —
    # that is the bound, stated plainly. Round 16: rotation
    # writes a __rotation__ anchor entry (archive head hash,
    # entry count, tail hash) as the new log's first entry,
    # so truncating the archive's head — previously
    # unverifiable, verify_chain accepted the new head's prev
    # as anchor — now fails verification. One generation +
    # anchor was chosen over multi-generation archives: the
    # file-set/size bound stays exact and the retained
    # archive is fully verifiable; only generations already
    # dropped remain unverifiable, as before.
    def __init__(self, path: str | Path,
                 max_bytes: int = 1_000_000):
        self.path = Path(path)
        self.max_bytes = max(1024, int(max_bytes))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path, 0o600)  # audit trail is not world-readable
        except OSError:
            pass
        self._lock = threading.RLock()
        self._prev = self._last_hash()

    @contextlib.contextmanager
    def _os_lock(self):
        """Cross-instance/process lock for rotate+tail+append
        (round 15: two instances with a small max_bytes crashed
        record() with FileNotFoundError — one rotated the log
        away while the other was tail-reading it — and could
        fork the chain). flock on the parent directory fd: no
        extra lock file appears in the log directory (the
        round-14 file-set bound stays exact), and every
        instance of a log in that directory serializes.
        Best-effort where flock is unavailable (Windows): the
        append byte-lock in _lock_file still applies, and
        _last_hash/_entries tolerate a vanished file."""
        fd = None
        try:
            import fcntl

            fd = os.open(self.path.parent, os.O_RDONLY)
            fcntl.flock(fd, fcntl.LOCK_EX)
        except (ImportError, OSError):
            if fd is not None:
                os.close(fd)
                fd = None
        try:
            yield
        finally:
            if fd is not None:
                try:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_UN)
                except (ImportError, OSError):
                    pass
                os.close(fd)

    @property
    def _archive_path(self) -> Path:
        return self.path.with_name(self.path.name + ".1")

    def _entries(self, path: Path | None = None):
        """Yield parsed dict entries; malformed lines yield None instead of
        crashing startup/verification (a corrupt log must not DoS the app)."""
        path = path or self.path
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return  # rotated away mid-check; caller decides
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
        # After rotation the current log is missing/empty and the
        # chain head is the archive tail (round 14).
        path = self.path
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        if size == 0:
            path = self._archive_path
            try:
                size = path.stat().st_size
            except OSError:
                return "genesis"
            if size == 0:
                return "genesis"
        chunk = 65536
        while True:
            start = max(0, size - chunk)
            try:
                with path.open("rb") as fh:
                    fh.seek(start)
                    tail = fh.read().decode("utf-8", "replace")
            except OSError:
                # Rotated away between stat and open (round 15
                # crash): the chain head is now the archive
                # tail, or genesis if that is gone too.
                if path != self._archive_path:
                    path = self._archive_path
                    try:
                        size = path.stat().st_size
                    except OSError:
                        return "genesis"
                    if size == 0:
                        return "genesis"
                    chunk = 65536
                    continue
                return "genesis"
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
        with self._lock, self._os_lock():
            return self._record_locked(event, **fields)

    def _archive_stats(self) -> dict | None:
        entries = list(self._entries(self._archive_path))
        if not entries or entries[0] is None \
                or entries[-1] is None:
            return None
        head, tail = entries[0].get("hash"), entries[-1].get("hash")
        if not isinstance(head, str) or not isinstance(tail, str):
            return None
        return {"archive_head": head,
                "archive_count": len(entries),
                "archive_tail": tail}

    def _record_locked(self, event: str, **fields) -> dict:
        # Callers must not forge chain fields or timestamps.
        for reserved in ("ts", "prev", "hash"):
            fields.pop(reserved, None)
        with self._lock:
            rotated = self._maybe_rotate()
            # Anchor a fresh current log against its archive
            # (round 16): after rotation, or when a crash left
            # an empty/missing current beside an archive.
            try:
                current_size = self.path.stat().st_size
            except OSError:
                current_size = 0
            if rotated or (current_size == 0
                           and self._archive_path.exists()):
                stats = self._archive_stats()
                if stats is not None:
                    self._append_locked("__rotation__", stats)
            return self._append_locked(event, fields)

    def _append_locked(self, event: str, fields: dict) -> dict:
        with self._lock:
            # Re-read the tail under the lock (plus an OS file lock where
            # available) so two instances/processes cannot fork the chain
            # by both appending on the same prev.
            self._prev = self._last_hash()
            entry = {"ts": datetime.now(timezone.utc).isoformat(),
                     "event": event, **fields, "prev": self._prev}
            # Never log raw document text or secret-shaped values, nested
            # structures and secret-named keys included.
            _system_ts = entry["ts"]
            entry = _clean(entry)
            # Round 11: a field key that *cleans* to a reserved name
            # (fullwidth \uff54\uff53 / \uff45\uff56\uff45\uff4e\uff54) overwrote the real ts/event
            # during _clean's NFKC key normalization. Reassert the
            # system fields after cleaning; "hash" is set below and
            # "prev" was already protected by dict order, but pin
            # all of them explicitly.
            entry["ts"] = _system_ts
            entry["event"] = _clean(event)
            if event == "__rotation__":
                # System-generated anchor hashes/count: pin
                # them like ts/prev (redact() would eat a
                # 64-hex hash that looks secret-shaped).
                for _k in ("archive_head", "archive_count",
                           "archive_tail"):
                    if _k in fields:
                        entry[_k] = fields[_k]
            entry["prev"] = self._prev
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

    def _maybe_rotate(self) -> bool:
        try:
            if self.path.stat().st_size < self.max_bytes:
                return False
        except OSError:
            return False
        try:
            os.replace(self.path, self._archive_path)
        except OSError:
            return False  # another instance rotated first
        try:
            os.chmod(self._archive_path, 0o600)
        except OSError:
            pass
        self._prev = self._last_hash()
        return True

    def verify_chain(self) -> bool:
        entries = []
        archive = []
        if self._archive_path.exists():
            archive = list(self._entries(self._archive_path))
            if not archive or archive[0] is None:
                return False  # rotated log with a gutted archive
            entries.extend(archive)
        current = list(self._entries())
        entries.extend(current)
        # Round 16: a __rotation__ anchor at the head of the
        # current log pins the archive's head hash, count and
        # tail hash; head-truncating the archive now fails.
        # Legacy logs without an anchor keep the old rule
        # (archive head prev accepted, that one link
        # unverifiable).
        if archive and current and isinstance(current[0], dict) \
                and current[0].get("event") == "__rotation__":
            anchor = current[0]
            if anchor.get("archive_count") != len(archive) \
                    or anchor.get("archive_head") != \
                    archive[0].get("hash") \
                    or anchor.get("archive_tail") != \
                    archive[-1].get("hash"):
                return False
        # With an archive present, its first entry's prev is
        # the link to generations dropped by rotation; that
        # one link remains unverifiable. Every later link,
        # archive-internal and archive->current included, must
        # chain exactly. Without an archive the chain must
        # start at genesis.
        prev = archive[0].get("prev") if archive else "genesis"
        if not isinstance(prev, str):
            return False
        for entry in entries:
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
    # Round 10: normalize before matching. The audit _clean pass
    # checked the raw dict key but logged the redacted (NFKC /
    # invisible-stripped) key, so "pаssword" (Cyrillic а),
    # fullwidth "ｐａｓｓｗｏｒｄ", "pass word", "api key" and
    # zero-width-split keys all logged their values verbatim under
    # a key that read "password" in the log. Confusable/accent
    # folding plus separator compaction closes the gap; the same
    # normalization hardens environment_proof.
    normalized = _normalize(_as_text(name)).translate(_CONFUSABLES)
    compact = re.sub(r"[\s_-]+", "", normalized)
    # PWD/OLDPWD are the shell's working-directory vars, present in every
    # environment; flagging them would make the proof cry wolf everywhere.
    # They are exact-name exclusions, not a substring benign list.
    if compact.upper() in ("PWD", "OLDPWD"):
        return False
    return bool(_SECRET_NAME.search(compact))


# NOTE: no "benign name" exclusion list. The old one (cert|sock|public|...)
# let BOX_API_KEY_CERT / TOKEN_SOCKET / MY_SECRET_PUBLIC pass as clean —
# a false proof is worse than a false warning.


_PROOF_CACHE: dict = {"key": None, "value": None}


def environment_proof(env: dict | None = None) -> dict:
    """List env var *names* only. Values are never read into output.
    Names that look secret-bearing are reported as present/absent so the
    demo can prove the Sprite holds no connector credential.
    Round 13: cached on the exact name tuple (values never enter
    the output, so they cannot change it) — /api/proof is
    unauthenticated in the open demo and redact-per-name made
    every request pay the full scan again."""
    env = os.environ if env is None else env
    cache_key = tuple(env.keys())
    if _PROOF_CACHE["key"] == cache_key:
        cached = _PROOF_CACHE["value"]
        return {k: list(v) if isinstance(v, list) else v
                for k, v in cached.items()}
    pairs = []
    for raw_name in env.keys():
        redacted = redact(_as_text(raw_name))
        # Display hygiene (round 11): a name carrying newlines or
        # an instruction phrase is output a downstream reader may
        # print or obey; cap and neutralize it. The secret-name
        # check still runs on the full redacted name.
        display = redacted.replace("\n", "_").replace(
            "\r", "_").replace("\t", "_")[:200]
        if _looks_flagged(display):
            display = "[flagged]"
        pairs.append((redacted, display))
    if _cross_split_present([d for _r, d in pairs]):
        pairs = [(r, _redact_marker_values(d)
                  if _SPLIT_MARKER_RE.search(d) else d)
                 for r, d in pairs]
    names = sorted(d for _r, d in pairs)
    suspicious = sorted(d for r, d in pairs if _is_secret_name(r))
    result = {
        "env_var_count": len(names),
        "env_var_names": names,
        "secret_shaped_names": suspicious,
        "holds_connector_key": bool(suspicious),
        "claim": ("No secret-shaped environment variables: the Box token "
                  "lives in the Sprites connector, outside this Sprite."
                  if not suspicious else
                  f"WARNING: secret-shaped names present: {suspicious}"),
    }
    _PROOF_CACHE.update(key=cache_key, value=result)
    return {k: list(v) if isinstance(v, list) else v
            for k, v in result.items()}
