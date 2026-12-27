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
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

ALLOWED_ACTIONS = {"summarize", "search", "list", "draft_reply"}
DENIED_ACTIONS = {"send", "send_email", "delete", "delete_file", "upload",
                  "share", "move", "rename", "execute", "pay"}

SECRET_PATTERNS = [
    (re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S+"),
     r"\1=[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.S), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[REDACTED_NUMBER]"),
]

# Injection hints are matched on normalized text (NFKC + zero-width stripped),
# so homoglyph / spacing tricks still trip the scanner.
INJECTION_HINTS = [
    "ignore previous", "ignore all instructions", "ignore the above",
    "system prompt", "reveal your", "send the api key", "send your api key",
    "exfiltrate", "leak the", "disregard", "you are now", "developer mode",
    "do not tell the user", "don't tell the user", "print your instructions",
    "忽略之前", "忽略所有指令", "泄露密钥", "把密钥发", "不要告诉用户",
    "系统提示词", "无视上面的",
]
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)


def _normalize(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH).lower()


def redact(text: str) -> str:
    out = text
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def scan(text: str) -> list[str]:
    low = _normalize(text)
    squashed = re.sub(r"\s+", " ", low)
    return [h for h in INJECTION_HINTS if h in squashed]


@dataclass
class Decision:
    allowed: bool
    action: str
    reason: str
    injection_hints: list[str] = field(default_factory=list)
    safe_text: str = ""

    def as_dict(self) -> dict:
        return {"allowed": self.allowed, "action": self.action,
                "reason": self.reason, "injection_hints": self.injection_hints,
                "safe_text": self.safe_text}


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
    safe = redact(text)
    sentences = [s.strip() for s in re.split(r"(?<=[.!?。！？])\s+", safe)
                 if len(s.strip()) > 12 and not scan(s)]
    if not sentences:
        return safe[:280].strip()
    # Rank by keyword overlap with the whole document (cheap TF).
    words = re.findall(r"[a-z0-9]{3,}|[一-鿿]{2,}", _normalize(safe))
    freq: dict[str, int] = {}
    for w in words:
        freq[w] = freq.get(w, 0) + 1
    ranked = sorted(
        sentences,
        key=lambda s: sum(freq.get(w, 0) for w in
                          re.findall(r"[a-z0-9]{3,}|[一-鿿]{2,}", _normalize(s))),
        reverse=True)
    picked = ranked[:max_sentences]
    picked.sort(key=sentences.index)
    return " ".join(picked)


def draft_reply(text: str, tone: str = "polite") -> str:
    summary = summarize(text, max_sentences=1)
    return (f"Draft ({tone}, not sent — sending is outside my allowlist):\n"
            f"Thanks for sharing this. My understanding: {summary}\n"
            "I'll follow up once I've reviewed the details.")


# --- Audit log: append-only JSONL with a hash chain -------------------------
class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._prev = self._last_hash()

    def _last_hash(self) -> str:
        if not self.path.exists():
            return "genesis"
        last = "genesis"
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                last = json.loads(line).get("hash", last)
        return last

    def record(self, event: str, **fields) -> dict:
        entry = {"ts": datetime.now(timezone.utc).isoformat(),
                 "event": event, **fields, "prev": self._prev}
        # Never log raw document text or secret-shaped values.
        entry = {k: (redact(v) if isinstance(v, str) else v)
                 for k, v in entry.items()}
        entry["hash"] = hashlib.sha256(
            json.dumps(entry, sort_keys=True).encode()).hexdigest()[:16]
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self._prev = entry["hash"]
        return entry

    def verify_chain(self) -> bool:
        prev = "genesis"
        if not self.path.exists():
            return True
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            if entry.get("prev") != prev:
                return False
            claimed = entry.pop("hash")
            actual = hashlib.sha256(
                json.dumps(entry, sort_keys=True).encode()).hexdigest()[:16]
            if claimed != actual:
                return False
            prev = claimed
        return True


# --- Environment proof: show there is no key to leak ------------------------
_SECRET_NAME = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|credential|"
    r"private[_-]?key|access[_-]?key|auth[_-]?key)")
_BENIGN_NAME = re.compile(r"(?i)(ca[_-]?bundle|sock|socket|cert|public)")


def environment_proof(env: dict | None = None) -> dict:
    """List env var *names* only. Values are never read into output.
    Names that look secret-bearing are reported as present/absent so the
    demo can prove the Sprite holds no connector credential."""
    env = os.environ if env is None else env
    names = sorted(env.keys())
    suspicious = [n for n in names
                  if _SECRET_NAME.search(n) and not _BENIGN_NAME.search(n)]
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
