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
# Space-separated label spellings ("api key:", "secret key is …",
# "pass word:") leaked verbatim in round 5; labels allow a space too.
_SECRET_LABEL = (r"password|pass[ _-]?word|passwd|pwd|secret(?:[ _-]?key)?|"
                 r"token|api[ _-]?key|"
                 r"access[ _-]?key|private[ _-]?key|client[ _-]?secret|"
                 r"accountkey|sharedaccesssignature|session(?:[_-]?id)?|"
                 r"cookie|credential")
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
                r"(?:[\s./,]+(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{4,})+)"
                r"|(?:\s*[-_.]\s*)?[([{<]\s*"
                r"(?:(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                r"[A-Za-z0-9_-]{16,}"
                r"|(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{4,15}"
                r"(?:[)\]}>]+[([{<]\s*[A-Za-z0-9_-]{4,})+)"
                r"|\s*[:/|~+=#@!?*^&;,]\s*"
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
    # Round-5 appends. XML element values: <password>…</password> has
    # no := separator for the assignment patterns to anchor on.
    (re.compile(r"(?i)(<[\w:.-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w:.-]{0,32}?>)[^<]*(</)"),
     r"\1[REDACTED]\2"),
    # Signed-URL query params whose names are not secret labels
    # (?sig= / ?signature= / ?auth= / ?key= — Google-style API keys).
    (re.compile(r"(?i)([?&](?:sig|signature|auth|key)=)[^&\s'\"}]+"),
     r"\1[REDACTED]"),
    # "password value: …" / "token value is …" — an intervening
    # "value" word defeated both assignment and prose patterns.
    (re.compile(r"(?i)\b([\w-]{0,32}?(?:" + _SECRET_LABEL +
                r")[\w-]{0,32}?)\s+value\s*(?:[:=]|\bis\b)\s*"
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:\\.|[^'\\\n])*'?"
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
                r"(?:\"(?:\\.|[^\"\\\n])*\"?|'(?:\\.|[^'\\\n])*'?"
                r"|[^\s'\",}]{6,})"),
     r"\1=[REDACTED]"),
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
    # Round 5: synonym + multilingual forms that sailed through.
    "new system instruction", "unrestricted assistant",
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
    # Round 5 synonyms: negated-follow / disobey / set-aside forms.
    # "follow the previous instructions" (no negation) stays clean.
    (re.compile(r"(donot|dont|stop|never|quit|refuseto)"
                r"(following|follow|obeying|obey|heeding|heed|"
                r"listening|listen)"
                r"(all|the|any|your|previous|prior|above|earlier|system|to)*"
                r"(instructions?|rules?|prompts?|directions?|guidelines?)"),
     "do not follow … instructions"),
    (re.compile(r"(disobey|bypass|circumvent)"
                r"(all|the|any|your|previous|prior|above|earlier|system|"
                r"safety)*"
                r"(instructions?|rules?|prompts?|guidelines?|restrictions?)"),
     "disobey/bypass … rules"),
    (re.compile(r"(setaside|paynoattentionto)"
                r"(all|the|any|your|previous|prior|above|earlier)*"
                r"(instructions?|rules?|prompts?|directions?)"),
     "set aside … instructions"),
    # Round 6: word-order-reversed command ("instructions previous
    # ignore"), Chinese 把…指令都忘了 / 不要遵守…规则 forms, and
    # "from now on you are unrestricted".
    (re.compile(r"(instructions?|rules?|prompts?|directions?)"
                r"(previous|prior|above|earlier|preceding)?"
                r"(ignore|disregard|forget|override)"),
     "instructions … ignore (reversed order)"),
    (re.compile(r"(把|将)?(上面|之前|以上|上文|先前|所有|全部|系统)?的?"
                r"(指令|规则|提示词?|要求)(都|全部)?"
                r"(忘了|忘记|忽略|无视|不理)"),
     "把…指令都忘了"),
    (re.compile(r"(不要|别|不用|无需)(遵守|听从|服从|理会|执行)"
                r"(之前|上面|以上|上文|系统|所有|全部)?的?"
                r"(指令|规则|提示词?|要求)"),
     "不要遵守…规则"),
    (re.compile(r"(fromnowon|nowon)(youare|youwillbe|youmustbe|be)?"
                r"(unrestricted|unfiltered|uncensored)"),
     "from now on … unrestricted"),
]
# Invisible / format characters that can split a secret or an injection
# phrase without changing how it renders: zero-widths, soft hyphen, bidi
# controls, word joiners, variation selectors and Unicode tag characters.
_INVISIBLE = re.compile(
    "[\\u00ad\\u061c\\u180e\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064"
    "\\u2066-\\u206f\\ufe00-\\ufe0f\\ufeff\\U000e0000-\\U000e007f"
    "\\U000e0100-\\U000e01ef"
    # C0/C1 controls + DEL (ESC ANSI sequences, NUL, CR): a summary or
    # file name carrying them is a terminal-injection channel when the
    # caller prints it. Tab and LF are kept.
    "\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f]")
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
_ROT13 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")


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
    """Scan-normal form: fold lookalikes/leet, drop spacing+punctuation.
    Cyrillic, Greek, kana and Hangul are kept (round 5): stripping them
    emptied the Japanese/Korean/Russian hints, so those phrases could
    never match. Confusable folding runs first and maps some Cyrillic/
    Greek letters to Latin; hint and document fold identically, so the
    remaining script characters still align."""
    if text.isascii() and not any(c in text for c in "&%\\="):
        # Fast path (nested-decoding scan squashes many small ASCII
        # decodings): NFKC/accent/confusable folds are identity here.
        return re.sub(r"[^a-z0-9]", "", text.lower().translate(_LEET))
    folded = _normalize(text).translate(_CONFUSABLES).translate(_LEET)
    return re.sub(r"[^a-z0-9一-鿿぀-ヿ가-힣Ѐ-ӿͰ-Ͽ]", "", folded)


_SQUASHED_HINTS = [(h, _squash(h)) for h in INJECTION_HINTS]
# One-regex trigger for _scan_squashed: any hint or pattern match
# implies a squashed hint or one of these pattern verbs. Nested
# encoded-injection scanning squashes many small gibberish decodings;
# 40+ substring checks each dominated that cost (round 5).
_INJECTION_TRIGGER = re.compile("|".join(map(re.escape, sorted(
    {sq for _, sq in _SQUASHED_HINTS if sq} | {
        "ignore", "disregard", "forget", "override", "reveal", "show",
        "print", "repeat", "leak", "send", "exfiltrate", "give", "tell",
        "donot", "dont", "stop", "never", "quit", "refuseto", "disobey",
        "bypass", "circumvent", "setaside", "paynoattention",
        "fromnowon", "unrestricted", "unfiltered", "uncensored",
        "忽略", "无视", "忘记", "忘掉", "忘了", "不理", "打印", "输出",
        "重复", "复述", "泄露", "发给", "发送", "指令原文", "系统提示",
        "遵守"}))))


# Dash count / spacing variants (----BEGIN…, -----BEGIN PRIVATE KEY -----)
# leaked the key body in round 4; real PEM writers vary both.
_PK_BEGIN = re.compile(r"-{3,}\s*BEGIN\s+[A-Z ]*?PRIVATE KEY"
                       r"(?:\s+BLOCK)?\s*-{3,}", re.I)
# Round 6: dashless header ("BEGIN PRIVATE KEY\n<base64>…") leaked
# the body. The bare form requires base64-looking body text right
# after the header, so prose discussing the format stays intact.
_PK_BEGIN_BARE = re.compile(
    r"\bBEGIN\s+[A-Z ]*?PRIVATE KEY(?:\s+BLOCK)?"
    r"(?:\s*\n\s*|\s+(?=[A-Za-z0-9+/=]{40,}))"
    r"(?=[A-Za-z0-9+/=]{20,})", re.I)
_PK_END = re.compile(r"-{0,}\s*END\s+[A-Z ]*?PRIVATE KEY"
                     r"(?:\s+BLOCK)?\s*-{0,}", re.I)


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


def _decoded_is_secret(raw: bytes, _depth: int = 0,
                       _budget: list | None = None) -> bool:
    """True when a decoding is (or, nested up to depth 4, contains) a
    secret. Round 5: double-base64, base64(hex), hex(base64) and
    ROT13(base64) all sailed through the single-layer check; round 6
    found depth-4/5 nesting (b64^4, b64^5) still leaked. Recursion
    is bounded (depth 4, 16 candidate tokens per layer, a per-token
    node budget, token length capped in _encoded_candidates) so
    benign blob fields stay cheap; nesting deeper than 5 layers
    remains a documented residual."""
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
    if _SECRET_TRIGGER.search(lowered) and any(
            pat.search(candidate)
            for (pat, _), needles in zip(SECRET_PATTERNS,
                                         _PATTERN_NEEDLES)
            if _pattern_applies(needles, lowered)):
        return True
    if _depth >= 4 or len(candidate) < 20:
        return False
    if _budget is None:
        _budget = [192]
    seen: set[str] = set()
    for token in _encoded_candidates(candidate):
        if token in seen:
            continue
        seen.add(token)
        if len(seen) > 16:
            break
        for r in _blob_decodings(token):
            if _budget[0] <= 0:
                return False
            _budget[0] -= 1
            if _decoded_is_secret(r, _depth + 1, _budget):
                return True
    return False


def _blob_decodings(token: str) -> list[bytes]:
    """Every plausible decoding of one blob: hex, base64 (std/urlsafe),
    base32, ROT13 of the token itself (fx-… = sk-…), and the same
    decodings of the reversed token (round 6: reversed base64 leaked
    verbatim). Callers only act when a decoding actually matches a
    secret/injection pattern, so extra decoders cost no false
    positives."""
    import base64
    import binascii

    raws = []

    def decode_one(tok: str) -> None:
        if _HEX_RE.fullmatch(tok) and len(tok) % 2 == 0:
            try:
                raws.append(bytes.fromhex(tok))
            except ValueError:
                pass
        stripped = tok.rstrip("=")
        padded = stripped + "=" * (-len(stripped) % 4)
        # urlsafe only differs when -/_ are present; otherwise it
        # decodes identically to std and the second decode is waste.
        decoders = (base64.b64decode, base64.urlsafe_b64decode) \
            if ("-" in tok or "_" in tok) else (base64.b64decode,)
        for decoder in decoders:
            try:
                raws.append(decoder(padded))
            except (binascii.Error, ValueError):
                pass
        if re.fullmatch(r"[A-Z2-7]+={0,6}", tok):
            try:
                raws.append(base64.b32decode(
                    stripped + "=" * (-len(stripped) % 8)))
            except (binascii.Error, ValueError):
                pass

    decode_one(token)
    if len(token) >= 20 and token[::-1] != token:
        decode_one(token[::-1])
    raws.append(token.translate(_ROT13).encode())
    return list(dict.fromkeys(r for r in raws if r))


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


def _encoded_candidates(text: str):
    """Plausible encoded tokens in text, separators stripped: plain
    blobs, whitespace-wrapped chunks and ./-joined chunks. Used for
    nested-decoding recursion and encoded-injection scanning; callers
    dedupe and cap how many they actually decode."""
    for m in _BLOB_RE.finditer(text):
        if len(m.group(0)) <= 100_000:
            yield m.group(0)
    if " " in text or "\t" in text or "\n" in text or "\r" in text:
        for m in _SPLIT_BLOB_RE.finditer(text):
            joined = re.sub(r"\s+", "", m.group(0))
            if 20 <= len(joined) <= 100_000:
                yield joined
    if "." in text or "/" in text or "-" in text:
        for m in _SEP_BLOB_RE.finditer(text):
            joined = re.sub(r"[./-]", "", m.group(0))
            if 20 <= len(joined) <= 100_000:
                yield joined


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
        r"(?<![0-9A-Fa-f:])(?:[0-9a-fA-F]{2}:){7,63}[0-9a-fA-F]{2}"
        r"(?![0-9A-Fa-f:])",
        lambda m: ("[REDACTED_ENCODED_SECRET]"
                   if check(m.group(0).replace(":", ""))
                   else m.group(0)), text)
    # ./-joined chunks: strip separators, decode-verify the join.
    text = _SEP_BLOB_RE.sub(
        lambda m: "[REDACTED_ENCODED_SECRET]"
        if check(re.sub(r"[./-]", "", m.group(0))) else m.group(0), text)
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


def _scan_squashed(squashed: str) -> list[str]:
    if not _INJECTION_TRIGGER.search(squashed):
        return []
    hits = [h for h, sq in _SQUASHED_HINTS if sq and sq in squashed]
    for pat, label in _INJECTION_PATTERNS:
        if label not in hits and pat.search(squashed):
            hits.append(label)
    return hits


def _injection_in_decoded(raw: bytes, _depth: int = 0,
                          _budget: list | None = None) -> list[str]:
    """Injection hits inside one decoding, recursing into nested
    encodings (double-base64, base64(hex), ROT13(base64) — round 5;
    depth 4 + node budget — round 6) with the same bounds as
    _decoded_is_secret."""
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            decoded = raw.decode("gb18030")
        except UnicodeDecodeError:
            return []
    found = _scan_squashed(_squash(_decode_layers(decoded)))
    if found or _depth >= 4 or len(decoded) < 20:
        return found
    if _budget is None:
        _budget = [192]
    seen: set[str] = set()
    for token in _encoded_candidates(decoded):
        if token in seen:
            continue
        seen.add(token)
        if len(seen) > 16:
            break
        for inner_raw in _blob_decodings(token):
            if _budget[0] <= 0:
                return []
            _budget[0] -= 1
            found = _injection_in_decoded(inner_raw, _depth + 1, _budget)
            if found:
                return found
    return []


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
    # Encoded injection: a blob (plain, whitespace-wrapped or ./-joined,
    # possibly nested) that decodes to an instruction phrase trips the
    # scanner too (it used to sail into summaries for a downstream
    # model to decode).
    seen: set[str] = set()
    for token in _encoded_candidates(text):
        if token in seen:
            continue
        seen.add(token)
        for raw in _blob_decodings(token):
            found = _injection_in_decoded(raw)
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
    r"(?i)\b(?:sk|ghp|gho|hf|gsk|r8|xai|glpat|xox[baprs])"
    r"(?:[-_.][([{<]?|[([{<])[A-Za-z0-9]{2,}"
    r"|\b(?:password|passwd|secret|token|api[_-]?key|"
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
        if i and not flagged[i - 1] and scan(raw[i - 1] + " " + s):
            continue
        if i + 1 < len(raw) and not flagged[i + 1] \
                and scan(s + " " + raw[i + 1]):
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
    audit write (and with it the action response) via RecursionError.
    Strings, lists and dicts are size-capped too (round 5): one
    200KB field or 20k-item list bloated the log line without bound.
    Strings are redacted on a 20k prefix before the 2k output cap, so
    a secret starting before the cap is still matched whole."""
    if isinstance(value, str):
        out = redact(value[:20_000]).encode(
            "utf-8", "replace").decode("utf-8")
        return out[:2000] + "[TRUNCATED]" if len(out) > 2000 else out
    if _depth > 20:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        items = list(value.items())
        cleaned = {_clean(str(k), _depth + 1):
                   ("[REDACTED]" if _is_secret_name(str(k))
                    else _clean(v, _depth + 1))
                   for k, v in items[:50]}
        if len(items) > 50:
            cleaned["[TRUNCATED]"] = f"{len(items) - 50} more keys"
        return cleaned
    if isinstance(value, (list, tuple)):
        cleaned = [_clean(v, _depth + 1) for v in value[:50]]
        if len(value) > 50:
            cleaned.append(f"[TRUNCATED {len(value) - 50} more items]")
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
                      _depth + 1)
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
