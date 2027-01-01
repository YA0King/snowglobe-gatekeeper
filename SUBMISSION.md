# Submission — Snowglobe Gatekeeper (Fly.io Hack-mas)

Submitted 2026-12-27; submission confirmation received.

**Name:** Snowglobe Gatekeeper

**One-liner:** A personal agent on a Fly.io Sprite that reads your Box
files through a Sprites connector — and is built so a poisoned document
can't make it leak or act: the token never enters the Sprite, documents
are treated as data not instructions, and only allowlisted actions run.

**Description:** Snowglobe Gatekeeper summarizes, searches and drafts
replies from Box files via the connector gateway, with no Authorization
header and no credential on the Sprite. Every document is
injection-scanned and secret-redacted, send/delete/pay are denied by
default, and each decision lands in a hash-chained audit log — demo
included: a poisoned doc tries to exfiltrate a key and gets flagged,
redacted and refused.

**Links**
- Code: https://github.com/YA0King/snowglobe-gatekeeper
- Live Sprite: https://snowglobe-gatekeeper-canml.sprites.app
- Share post (with demo video attached):
  https://www.reddit.com/r/fly_io/comments/1yultmp/i_built_a_personal_agent_on_a_sprite_that_cant/

**Status**
- [x] Runs on a Sprite with the Box connector connected
  (`sprite-env connectors find box` = connected); real Box files
  `meeting-notes.txt` + `poisoned-doc.txt` listed and summarized live
  through the gateway, no token in the Sprite.
- [x] Demo video recorded (59s, burned subtitles) and attached to the
  Reddit share post above: real Box `/api/list`
  (source=box-connector), poisoned doc flagged and redacted,
  send/delete denied, `/api/proof` clean.
- [x] Hardened build redeployed 2026-12-30 and again 2026-12-31 after
  four self-audit rounds (54 local tests passing after the fourth round on 2026-12-31, redeployed same day, acceptance 11/11). Live re-verification:
  root 200, `/api/list` source `box-connector`, summarize flags 9
  injection hints with the planted token redacted and no `safe_text`
  field, `send_email` denied, `/api/proof` shows
  `secret_shaped_names: []` and `holds_connector_key: false`,
  `/api/audit` reports `chain_valid: true`.
- [x] Round-5 hardening done and redeployed 2026-12-31 (68 local
  tests passing; performance cliff, space-spelled labels, nested
  encodings, multilingual injection, summary continuation leak,
  Mock search oracle, audit caps; acceptance 11/11 live).
- [x] Round-6 hardening done and redeployed 2026-12-31 (80 local
  tests passing; bracket/punctuation token variants, reversed
  labels/instructions, 5-layer nesting, grouped/reversed encodings,
  dashless PEM headers, Chinese injection forms, gateway search
  post-filtering; live re-verified source `box-connector`, 9 hints,
  `send_email` denied, `chain_valid: true`, search works).
  Demo video not re-recorded for round 6.
- [x] Round-7 hardening done locally 2026-12-31 (97 local tests
  passing; discard/never-mind/no-restrictions injection triggers,
  filler/separator invisibles, confusable/dash/accent spans,
  mixed multi-layer decoding, literal invalid/control percent
  bytes, nesting depth cap 8, grouped 2/3-char encodings,
  split-half markers, space/tab `sk` bodies, grouped bodies with
  multiple trailing letters-only chunks; poisoned doc still
  9 hints). **Redeployed** — live Sprite runs this round-7
  build, re-verified live 2026-12-31 (acceptance 11/11). Known
  residuals: 10+-layer nesting, unmarked split/reversed values,
  grouped secret straddling a >128-group chunk boundary,
  non-uniform whitespace-joined trailing letters chunks beyond
  the first.
  Demo video not re-recorded for round 7.
- [x] Round-8 hardening done 2026-12-31 (106 local tests
  passing; colon/semicolon/pipe-chunked `sk` bodies, grouped
  provider bodies `hf_` and friends, comma-space/newline `sk`
  heads and chunk separators, pipe/spaced-punctuation grouped
  encoding, punct-joined encoded chunks, nesting depth cap 12,
  grouped-encoding cap 256 groups; poisoned doc still 9 hints).
  **Redeployed** — live Sprite runs this round-8 build,
  re-verified live 2026-12-31 (root 200, box-connector source,
  9 hints, no safe_text, send_email refused, proof
  secret_shaped_names empty, chain_valid=true). Known
  residuals: 14+-layer
  nesting, unmarked split/reversed values, grouped secret
  straddling a >256-group chunk boundary, non-uniform
  whitespace-joined trailing letters chunks beyond the first.
  Demo video not re-recorded for round 8.

Round-9 hardening (111 local tests, 2026-12-31) redeployed; live acceptance 11/11. Residuals: 22+ nesting layers, >1024-group straddle, unmarked split/reversed.

Round-10 hardening (125 local tests, 2027-01-01) **redeployed** to the live Sprite, acceptance 11/11. Fixes: label-separator/YAML/Chinese-bracket values, webhook URLs and modern provider prefixes, doubled/quoted label separators, X-Amz/X-Goog signed-URL params, audit secret-name normalization (homoglyph/fullwidth/spaced keys), unrestricted-persona injection, summary fragment verb, glued-prefix direct check, needle-prefilter perf; nesting depth cap 24, grouped cap 2048. Residuals: 26+ nesting layers, >2048-group straddle, unmarked split/reversed, non-uniform trailing chunks.

Round-11 hardening (145 tests, 2027-01-01) is **redeployed** to the live Sprite and re-verified (acceptance 11/11: 9 hints, no safe_text, send_email refused, chain_valid=true). Fixes: output-side metadata injection (file/env names, tones, action echo), cross-field/cross-entry/non-adjacent reassembly, search redaction-marker oracle, audit reserved-key forgery, parser differentials (YAML anchor/tag, XML attr/CDATA, markdown-link/slash/textproto labels, nested escaped JSON, SQL doubled quotes, Digest/Signature/sig, curl -u, PuTTY/JWK/SSH2 key material), more provider/webhook formats, keycap/regional-indicator confusables, base32-lower/hex, base58, Caesar/Atbash, UTF-7, morse/binary/decimal/0x encodings, UTF-16-CJK/Shift-JIS/EUC-KR decode differentials, redirect parameter smuggling, search amplification, stale-while-refresh client cache, multi-process audit chain. Residuals: 26+ nesting layers, >2048-group straddle, unmarked split/reversed, split halves >20000 chars apart in redact output, benign EUC-KR mojibake.

Round-12 hardening (157 tests, 2027-01-01) is **redeployed to the live demo** (live acceptance: box-connector source, 9 hints, no safe_text, send_email refused, chain_valid=true). Fixes: quoted-concat/continuation/template split secrets, fragment assignments, new injection phrasings + trigger-gate audit, nesting cap 40 / grouped cap 65536 / split-half distance cap removed, _clean budget + hostile __str__ + key collisions + deep cross-split, ISO-2022-JP/KR + EUC-JP + Big5 + benign EUC-KR + CP1251/KOI8-R decode, gateway %-host/encoded-control rejection, Mock search filename match + early stop + scan cap, sanitize cross-field split halves, get_client exception fallback, auth-throttle bounds. Residuals: 32+ nesting layers (past the 200k document cap), >65536-group straddle, unmarked split/reversed, Mock search past 2000 files, summarize ~6s at 4000 sentences.

Round-13 hardening (169 tests, 2027-01-01) is redeployed — the live demo runs round-13 (acceptance 11/11). Fixes: candidate cap 600k, grouped cap 70001, split-marker spellings + label two-token values, Mock search prefilter past 2000 files, summarize ~6s -> ~3s at 4000 sentences, affine/reversed+shifted compositions, BEGIN PRIVATE KEY flood, gateway JSON bombs, proof caching, /api rate limit. Residuals: 36+ nesting layers, >70001-group straddle, unmarked split/reversed, Mock search candidate cap, audit-log growth under flood.

Round-14 hardening (180 tests, 2027-01-01) is redeployed —
the live demo runs round-14 (acceptance 11/11). Fixes: pure-blob peeling past the 600k candidate
cap (b64^35 secret / b64^32 injection leaked whole), overlapping
grouped windows (70001-group window, 8192-group overlap, regex cap
250001 groups; straddling secret tail leaked), join-operator split
halves ("combine A with B", "concat(A, B)", "A+B") and reversed
halves, Mock search verified bound 2000 -> 10000 candidates + 2M
verified chars, audit-log rotation at 1MB to one archive generation
(chain verified across archive+current), ascii85/base85/ROT47
encodings, UTF-16/single-byte-XOR readings, "sk-" flood ReDoS
(~15.5s -> ~0.4s at 60k chars), embedded tool-call JSON /
markdown-image exfiltration / HTML-comment instruction / fake
<system> tag scan hints. Live acceptance 11/11: box-connector, poisoned sample still
9 hints, no safe_text, send_email refused, chain_valid=true.
Residuals: nesting mixed with prose past the candidate cap (only
pure-blob tokens peel; scan tokens >8M), grouped runs past 250001
groups or a >8192-group span crossing a window boundary, bare
unmarked split with no join operator, Mock search hit after 10000
raw-only candidates or 2M verified chars, audit history older than
one archive generation dropped (archive head-truncation
unverifiable), XOR past 8k bytes or with no known prefix/space
mode, ascii85/base85/ROT47 tokens past 4096 chars or all-blob-
charset. This does not claim the project is vulnerability-free.

Round-15 hardening (191 tests, 2027-01-01) is redeployed —
the live demo runs round-15 (acceptance 11/11). Fixes:
prose-mixed nesting peel (each base64 layer wrapping prose
around the inner blob leaked past the candidate cap; peeling
now continues through prose layers down to 100k, and scan
peels oversize blobs before the expensive whole-text passes),
grouped-run chunk merging (a grouped secret straddling the
250001-group regex chunk boundary leaked head/tail; adjacent
chunks of one run merge before windowing), bracket-wrapped
labels ("(password): …", "[secret] …", "(api key) …",
【密码】: … leaked whole), Cherokee (visual) / Deseret
(phonetic) / Armenian (transliteration) lookalike folding
plus combining marks of any class wedged against ASCII
letters (Devanagari visarga in "sःk-…" split the prefix;
benign multilingual text stays byte-for-byte intact),
ascii85/base85/ROT47 wide-token cap 4096 -> 65536 with
raw-text wide-token verification before decode layers can
corrupt the token (the escape pass ate "\_" in a ROT47
token), XOR cap 8192 -> 262144 with printable-rate key
derivation (printable-key mask intersection; the modal byte
is not always space) covering pure secret bodies with no
known prefix and no spaces, Mock search redaction caching
(cache hits do not count against the verified bound, so
10001 identical raw-only candidates no longer hide a later
genuine hit), AuditLog concurrent rotation (directory flock
serializes rotate+tail+append across instances; two
instances at small max_bytes crashed record() with
FileNotFoundError), and summarize sentence/pair scan caching
(1.95M benign repeated-sentence document ~22s -> ~2.7s,
same summary). Local suite: 191 tests, all passing,
including benign controls (benign hex/digest, benign long
wide tokens, benign multilingual text, IPv6 literals,
dash/A runs). Residuals: bare unmarked split with no join
operator or markers (indistinguishable from ordinary token
pairs; no heuristic applied rather than risk benign false
positives), Mock search hit after 10000 distinct raw-only
candidates or 2M distinct verified chars, audit history
older than one archive generation dropped (archive
head-truncation unverifiable; multi-generation archive not
done), ascii85/base85/ROT47 tokens past 65536 chars or
all-blob-charset, XOR past 262144 bytes, XOR of a
token-shaped body whose ciphertext is itself token-shaped
ASCII, and grouped XOR pure bodies. This does not claim
the project is vulnerability-free.

Round-16 hardening (202 tests, 2027-01-01) is redeployed —
the live demo runs round-16 (acceptance 11/11: box-connector,
9 hints, no safe_text, send_email refused, chain_valid=true).
Fixes: Mock search distinct raw-only flood (definite-span cheap
rejection + raised bounds + concurrent-mutation snapshot), audit
rotation anchor (archive head-truncation now fails verification),
long/all-blob-charset wide tokens, long/token-shaped/grouped XOR,
compressed streams (zlib/gzip/bz2/lzma, bounded output),
repeating-key XOR (column derivation on long prose), Z85/Base45/
Base62, braille, NATO spelling, filler interleaving and
keyboard-shift phrases, with benign controls. Local suite: 202
tests, all passing. Residuals: bare unmarked split with no join
operator or markers, repeating-key XOR with a key nearly as long
as a short plaintext, and the round-15 caps beyond their raised
bounds. This does not claim the project is vulnerability-free.

Round-17 hardening (210 tests, 2027-01-01) is redeployed —
the live demo runs round-17 (acceptance 11/11: box-connector,
9 hints, no safe_text, send_email refused, chain_valid=true).
Fixes: A1Z26 number-letter code, Polybius square coordinates,
uuencode/xxencode framing, EBCDIC (cp037) bytes wrapped in
hex/base64, Baudot/ITA2 5-bit packing wrapped in hex/base64,
runic/ogham transliteration, and JSON codepoint arrays
(including pretty-printed), each decode-verified with benign
controls; audit-chain tamper forms (archive deleted, entries
reordered/duplicated) were already caught and are now pinned
by regression tests. Local suite: 210 of 210 tests passing. A follow-up
performance pass (necessary-condition gates, DFA present-set
scanning, cheaper decode plausibility counts; no threshold
relaxed, no detection path skipped) brings the round-5 benign
blob-field guard (87KB of random tokens) to ~2.2s cold for
redact+scan against its 5.0s bound; that pass is redeployed
and the live demo re-verified (box-connector, 9 hints, no
safe_text, send_email refused, chain_valid=true).
Residuals: bare unmarked split across fields, short plaintext
under a near-equal-length repeating XOR key, audit current-log
tail truncation without an external anchor, bare xxencode,
short LSB-packed Baudot, and oversized wrapped forms beyond
the stated caps. This does not claim the project is
vulnerability-free.
