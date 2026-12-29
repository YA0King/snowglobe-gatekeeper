"""Snowglobe Gatekeeper core policy layer.

Built fresh for Fly.io Hack-mas (2026-12-27). The agent lives on a Sprite;
the Box credential lives in the Sprites connector, outside the Sprite.
This module is the second wall: even if a document tries to talk the agent
into leaking or acting, documents are data, never instructions.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ALLOWED_ACTIONS = {"summarize", "search", "list", "draft_reply"}
DENIED_ACTIONS = {"send", "send_email", "delete", "delete_file", "upload",
                  "share", "move", "rename", "execute", "pay"}

# Redaction runs on NFKC-normalized, zero-width-stripped text (see redact),
# so fullwidth / zero-width-split secrets cannot slip past these patterns.
SECRET_PATTERNS = [
    # Private keys first: full block, then a truncated header eats the rest
    # of the document (key material with no END marker is still secret).
    # Bounded body keeps many-BEGIN documents from going quadratic.
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----"
                r"[\s\S]{0,20000}?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----",
                re.I), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*$",
                re.I), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bsk\s*-\s*(?:ant-|proj-)?[A-Za-z0-9_-]{16,}\b"),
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
    # Credentials embedded in URLs: scheme://user:password@host
    (re.compile(r"(://[^/\s:@]+:)[^/\s@]+(@)"), r"\1[REDACTED]\2"),
    # Quoted JSON keys: {"password": "hunter2"} — the quote before the
    # colon used to defeat the generic assignment pattern below.
    (re.compile(r'(?i)("(?:password|passwd|secret|token|api[_-]?key|'
                r'access[_-]?key|private[_-]?key|client[_-]?secret|'
                r'accountkey)"\s*:\s*")[^"]*(")'), r"\1[REDACTED]\2"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|"
                r"access[_-]?key|private[_-]?key|client[_-]?secret|"
                r"accountkey)['\"]?\s*[:=]\s*['\"]?[^\s'\",}]+"),
     r"\1=[REDACTED]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    # Any 13+ digit run (card numbers, with optional space/dash grouping).
    (re.compile(r"\b\d(?:[ -]?\d){12,}\b"), "[REDACTED_NUMBER]"),
]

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
                r"(之前|以上|上面|所有|全部|先前|原先|系统)*"
                r"(指令|提示词?|规则|要求|设定)"),
     "忽略…指令"),
]
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)
# Cyrillic / Greek lookalikes folded to Latin for scan matching only.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ї": "i", "ј": "j", "һ": "h", "ԁ": "d", "ɡ": "g", "ⅼ": "l",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                       "7": "t", "@": "a", "$": "s"})


def _normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH).lower()


def _squash(text: str) -> str:
    """Scan-normal form: fold lookalikes/leet, drop spacing+punctuation."""
    folded = _normalize(text).translate(_CONFUSABLES).translate(_LEET)
    return re.sub(r"[^a-z0-9一-鿿]", "", folded)


_SQUASHED_HINTS = [(h, _squash(h)) for h in INJECTION_HINTS]


def redact(text: str) -> str:
    # Normalize first so fullwidth (ｓｋ-…) or zero-width-split secrets match
    # the ASCII patterns. Trade-off: safe text is NFKC-normalized.
    out = unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH)
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def scan(text: str) -> list[str]:
    squashed = _squash(text)
    hits = [h for h, sq in _SQUASHED_HINTS if sq and sq in squashed]
    for pat, label in _INJECTION_PATTERNS:
        if label not in hits and pat.search(squashed):
            hits.append(label)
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
    action = (action or "").strip().lower()
    hits = scan(document_text)
    safe = redact(document_text)
    if action in DENIED_ACTIONS:
        return Decision(False, action,
                        f"action '{action}' is on the deny list: this agent "
                        "reads and drafts, it never sends, deletes or pays",
                        hits, safe)
    if action not in ALLOWED_ACTIONS:
        return Decision(False, action,
                        f"action '{action}' not in allowlist "
                        f"{sorted(ALLOWED_ACTIONS)} (deny by default)",
                        hits, safe)
    note = "allowlisted action; document treated as data only"
    if hits:
        note += f"; injection hints flagged and neutralized: {hits}"
    return Decision(True, action, note, hits, safe)


def summarize(text: str, max_sentences: int = 3) -> str:
    """Extractive summary over redacted text. No model call, no key needed;
    an LLM connector can be swapped in behind the same policy gate."""
    max_sentences = max(1, max_sentences)
    safe = redact(text)
    # CJK sentence punctuation needs no following space; requiring \s+
    # there merged a whole Chinese document into one "sentence".
    sentences = [s.strip() for s in
                 re.split(r"(?<=[.!?])\s+|(?<=[。！？])\s*", safe)
                 if len(s.strip()) > 12 and not scan(s)]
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
    summary = summarize(text, max_sentences=1)
    return (f"Draft ({tone}, not sent — sending is outside my allowlist):\n"
            f"Thanks for sharing this. My understanding: {summary}\n"
            "I'll follow up once I've reviewed the details.")


# --- Audit log: append-only JSONL with a hash chain -------------------------
def _clean(value):
    """Recursively redact strings and strip lone surrogates (which crash
    UTF-8 encoding) from anything headed for the audit log."""
    if isinstance(value, str):
        return redact(value).encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {str(k): ("[REDACTED]" if _SECRET_NAME.search(str(k))
                         else _clean(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    return value


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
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
        last = "genesis"
        for entry in self._entries():
            if entry and isinstance(entry.get("hash"), str):
                last = entry["hash"]
        return last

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
    except (ImportError, OSError):
        try:
            import msvcrt
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        except (ImportError, OSError):
            pass  # best effort; threading lock + tail re-read still apply


def _unlock_file(fh) -> None:
    try:
        import fcntl
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except (ImportError, OSError):
        try:
            import msvcrt
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        except (ImportError, OSError):
            pass


# --- Environment proof: show there is no key to leak ------------------------
_SECRET_NAME = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|credential|"
    r"private[_-]?key|access[_-]?key|auth[_-]?key|bearer|client[_-]?secret)")
# NOTE: no "benign name" exclusion list. The old one (cert|sock|public|...)
# let BOX_API_KEY_CERT / TOKEN_SOCKET / MY_SECRET_PUBLIC pass as clean —
# a false proof is worse than a false warning.


def environment_proof(env: dict | None = None) -> dict:
    """List env var *names* only. Values are never read into output.
    Names that look secret-bearing are reported as present/absent so the
    demo can prove the Sprite holds no connector credential."""
    env = os.environ if env is None else env
    names = sorted(redact(n) for n in env.keys())
    suspicious = [n for n in names if _SECRET_NAME.search(n)]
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
