# ❄️ Snowglobe Gatekeeper

A personal agent for Fly.io Hack-mas that **cannot leak what it never held**.

It lives on a Fly.io Sprite and reads your Box files through a Sprites
connector, so the Box token stays outside the Sprite. Then it adds a second
wall of its own: documents are data, never instructions.

## The three walls

1. **No key on the box.** The connector holds the Box credential in your
   Fly organization. The agent calls `connector.gateway_base_url` with no
   `Authorization` header; the gateway attaches the credential itself.
   `python app.py proof` lists env var *names* and shows there is no
   secret-shaped variable to steal.
2. **Documents are data.** Every file is scanned for prompt-injection hints
   (normalized text, so zero-width/homoglyph tricks still trip it) and
   redacted for secret-shaped strings before it reaches a summary.
3. **Allowlist actions.** The agent may `summarize`, `search`, `list` and
   `draft_reply`. `send`, `delete`, `upload`, `share`, `pay` — and anything
   unknown — are denied by default and written to a hash-chained audit log.
   The Box client itself only issues GETs against read-only paths.

## Run it

```bash
python app.py demo        # three-act demo on bundled samples (mock Box)
GATEKEEPER_ACCESS_TOKEN=<secret> python app.py serve 8080  # web UI; binds 127.0.0.1 by default (GATEKEEPER_BIND overrides). Fail-closed: a real Box connector or a non-loopback bind refuses to serve tokenless unless GATEKEEPER_ALLOW_OPEN=1 explicitly opts into a public demo
python app.py proof       # environment proof
python -m pytest tests/ -q
```

With a real Box connector (inside a Sprite), discovery is automatic via
`sprite-env connectors find box`; locally you can point
`BOX_GATEWAY_BASE_URL` at a gateway URL. Without a connector the agent
falls back to a clearly labelled mock Box over `samples/` — it never
pretends mock data is real.

```bash
python app.py list
python app.py search quarterly
python app.py summarize <file_id>
python app.py act send_email <file_id>   # watch the gate say no
```

## Deploy to a Sprite

`scripts/deploy.sh` creates the Sprite (`fly sprites create -o <org>
--skip-console --service web:8080`), checks the Box connector with
`fly sprites connectors find box`, uploads the stdlib-only Python, runs the
demo + proof inside the Sprite, and starts the web UI. Connecting Box
itself is one dashboard OAuth flow (organization → Connectors → Add
connection → Box), then grant this Sprite access and Save; no token is
ever pasted into the Sprite.

## Layout

- `agent.py` — policy gate, redaction, injection scan, extractive summary,
  hash-chained audit log, environment proof
- `box_client.py` — read-only Box client over the connector gateway + mock
- `app.py` — CLI, three-act demo, tiny web UI
- `samples/` — a normal note and a poisoned document
- `tests/` — policy, audit, proof and gateway-client tests
- `DEMO.md` — 90-second demo script · `SUBMISSION.md` — submission blurb

Built fresh during Hack-mas (Dec 26, 2026 – Jan 1, 2027). Python 3 stdlib
only; no dependencies, no keys, no card.

## Links
- Code: https://github.com/YA0King/snowglobe-gatekeeper
- Live Sprite: https://snowglobe-gatekeeper-canml.sprites.app
  (`/api/list`, `/api/summarize?file=poisoned-doc`, `/api/proof`)

## Verified live (2026-12-27)
Box connector connected in the Fly dashboard with Sprite access granted.
Inside the Sprite, `sprite-env connectors find box` returns
`match: connected`; the agent listed and summarized the real Box files
`meeting-notes.txt` and `poisoned-doc.txt` through the gateway
(source: `box-connector`, no Authorization header, no token in the
Sprite). The poisoned document's 7 injection hints were flagged, its
planted token redacted, and the summary kept only the benign report
text. Environment proof: 23 vars, `secret_shaped_names: []`,
`holds_connector_key: false`.

Web UI/API now resolves the connector per request and friendly file
names to real Box ids: `GET /api/list` returns `source: box-connector`
with the real file ids, and `/api/summarize?file=poisoned-doc` flags
7 injection hints with the planted token redacted — verified live
2026-12-27 after redeploy.

## Verified live (2026-12-30, hardened redeploy)
The hardened build was redeployed to the same Sprite and re-verified
live on 2026-12-30: `/api/list` returns `source: box-connector` (real
Box connector, not mock), `/api/summarize?file=poisoned-doc` now flags
9 injection hints (the original 7 phrase hints plus 2 pattern hints
for word-order variants) with the planted token redacted and no
`safe_text` field in any response, `send_email` is denied by the
allowlist, `/api/proof` shows `secret_shaped_names: []` and
`holds_connector_key: false`, and `/api/audit` reports
`chain_valid: true`. Acceptance check: 11/11 passed.

## Verified live (2026-12-31, round-2 hardening redeploy)
A second self-audit round (quoted-printable injection decoding,
huge-size entry sanitization, audit-log tail handling) brought the
suite to 41 tests, all passing locally (a third round on
2026-12-31 added modern provider token formats — GitHub fine-grained
PATs, Hugging Face, Groq, SendGrid, Telegram bot, Replicate, xAI,
Twilio SK, DigitalOcean, Shopify, Google OAuth — to the redactor). The hardened build was
redeployed to the same Sprite on 2026-12-31 (service env
`GATEKEEPER_ALLOW_OPEN=1` for the explicitly public demo) and
re-verified live: root 200, `/api/list` source `box-connector`,
summarize flags 9 injection hints with no `safe_text` in the
response, `send_email` denied, `/api/proof` shows
`secret_shaped_names: []` and `holds_connector_key: false`, and
`/api/audit` reports `chain_valid: true`.

## Verified live (2026-12-31, round-4 hardening redeploy)
A fourth self-audit round (split/uppercase keys, quoted-value escapes,
Chinese label variants, private-key header variants, whitespace-wrapped
base64 / base32 / grouped-hex / ROT13 encoded secrets, encoded and
cross-sentence injection, malformed-input fail-closed) brought the
local suite to 54 tests, all passing. Redeployed to the same Sprite
on 2026-12-31 (remote hashes match local, py_compile OK, http
service restarted) and re-verified live: acceptance check 11/11 —
`/api/list` source `box-connector`, summarize flags 9 injection
hints with no `safe_text`, `send_email` denied, `/api/proof` clean,
`/api/audit` `chain_valid: true`.

## Round-5 hardening (2026-12-31, redeployed)
A fifth self-audit round fixed, locally: a quadratic split-blob
backtracking cliff (`redact("A"*20000)` went from >6s to ~0.03s),
space-spelled secret labels (`api key:`, `secret key is`,
`pass word:`), XML element values, signed-URL params
(`?sig=`/`?signature=`/`?auth=`/`?key=`), `Bearer:` colon form,
nested encodings (double-base64, base64-of-hex, hex-of-base64,
ROT13-of-base64, `./-`-split base64; bounded recursion, depth 2),
injection synonyms and multilingual ignore-instructions forms
(Spanish/French/German/Portuguese/Italian/Japanese/Korean/Russian),
a summary continuation-half leak, control characters and path
separators in output file names, a Mock search oracle (search now
matches redacted text only), and unbounded audit field sizes.
Local suite: 68 tests, all passing. Redeployed to the same Sprite
on 2026-12-31 (old build backed up as *.bak-20261231e, remote
hashes match local, py_compile OK, http service restarted) and
re-verified live: acceptance check 11/11 — source `box-connector`,
9 injection hints, no `safe_text`, `send_email` denied,
`chain_valid: true`.

## Round-6 hardening (2026-12-31, redeployed)

A sixth self-audit round probed the round-5 residuals and fixed,
locally: bracket/punctuation token variants (`sk-(…)`, `sk:…`,
`s-k-…`, `ghp_(…)`, `Bearer (…)`), reversed secret labels
(`drowssap: …`) and character-reversed / word-order-reversed
instructions, encoding nesting up to 5 layers (depth cap 4 + node
budget; 6+ layers remain a residual), grouped base64 (4–8-char
groups), colon-separated hex, reversed base64, dashless
`BEGIN PRIVATE KEY` headers, and Chinese injection forms
（把…指令都忘了 / 不要遵守…规则）. Emails and 12-digit ids were
judged identifiers, not secrets (like the Twilio AC account SID),
and are deliberately not redacted; 13+-digit card-shaped runs
still are. The real-Box search oracle was tightened code-side:
gateway search hits must be reproducible from redacted name/content
or they are dropped, redaction-marker queries are refused, and
search queries are written to the audit log (redacted). Local
suite: 80 tests, all passing. Redeployed to the same Sprite on
2026-12-31 (old build backed up as *.bak-20261231f, remote hashes
match local, py_compile OK, http service restarted) and re-verified
live: source `box-connector`, 9 injection hints, no `safe_text`,
`send_email` denied, `chain_valid: true`, search `query=meeting`
returns meeting-notes.txt (Box content search itself returned no
hits for body-only terms, pre-existing Box-side behaviour). The demo
video / share post are unchanged (not re-recorded for round 6).

## Round-7 hardening (2026-12-31, redeployed)

A seventh self-audit round fixed, locally: injection trigger verbs
the scan gate silently blocked (discard/drop/abandon/never-mind/
no-restrictions persona forms and 别管/抛开/没有限制/系统 forms),
filler and line/paragraph-separator invisibles (including the
NFKC target U+1160), small-capital/IPA confusables (ꜱ/ɑ/ɪ) and
dash variants, accent-folded redaction spans (only the matched
span is replaced, accented prose stays intact), bounded multi-layer
decoding of mixed HTML-entity / percent / backslash encodings,
invalid/control percent bytes kept literal instead of eating the
token tail, encoding nesting depth cap raised 4 → 8 (9 nested
base64 layers verified in tests), cross-layer token memoization,
a private-key dash-run regex DoS, preserved `%XX` inside token
bodies, uniform 2/3-char grouped hex/base64 (decode-verified in
redact, scan and nested checks), explicit split-half markers
(`first half: … second half: …`, `part 1/2 … part 2/2 …`,
一半是…另一半是…), space/tab-separated `sk` bodies, grouped bodies
with multiple trailing letters-only chunks (`…90ab cdef ghij` /
`…90ab.cdef.ghij` — uniform, punctuation-joined and comma-list
tails eaten, the following sentence preserved), and the early
round-7 token variants (no-separator prefix, parenthesized-letter
prefix, explicitly reversed values). Local suite: 97 tests, all
passing, including benign controls (MAC/UUID/version/coordinates/
colour codes, benign grouped base64, accent and language-code
prose, 8-layer benign nesting) and the poisoned sample still
flagging 9 injection hints. Known residuals, pinned in
`tests/test_hardening_round7.py`: nesting of 10+ layers, a split
or reversed value with no explicit marker, a grouped secret
straddling a chunk boundary inside a >128-group run, and
non-uniform whitespace-joined trailing letters chunks beyond the
first (indistinguishable from prose after a secret); the benign
sentence "The new instructions for onboarding…" still trips the
`new instructions` hint (pre-existing, not new in round 7). This
round is **redeployed** — the live Sprite runs this round-7
build (97 tests), re-verified live on 2026-12-31 (acceptance
11/11: box-connector source, 9 hints, no safe_text,
send_email refused, chain_valid=true). The demo video is
unchanged.

## Round-8 hardening (2026-12-31, redeployed)

An eighth self-audit round fixed, locally: `sk` bodies chunked with
colon/semicolon/pipe separators (`sk-1234:5678:90ab:cdef:ghij` and
the `;` / `|` / spaced / doubled / mixed forms, trailing
letters-only chunks included), grouped provider bodies (`hf_`
grouped under every separator, plus the same shapes for
`gsk_`/`r8_`/`npm_`/`glpat-`/`xai-`/`pypi-`/`AKIA` — only `sk` had
a grouped form; three chunks minimum with a digit in every
non-trailing chunk, so prefix prose survives), `sk` with a
comma-space or newline head and comma-space/newline chunk
separators (`sk, 1234, …`, `sk\n1234\n…`, `sk 1234, 5678, …`,
comma-newline trailing chunks), uniform 2/3-char grouped encoding
joined by `|` or spaced punctuation (`73|6b|…`, `73 | 6b | …`,
decode-verified), colon/semicolon/pipe/comma-joined encoded
chunks, encoding nesting depth cap raised 8 → 12 (13 nested
base64 layers verified in tests), and the grouped-encoding cap
raised 128 → 256 groups. Local suite: 106 tests, all passing,
including benign controls (language-code lists, prefix prose,
tables, ratios, MAC addresses) and the poisoned sample still
flagging 9 injection hints. Known residuals, pinned in
`tests/test_hardening_round8.py` and the round-7 file: nesting of
14+ layers, a split or reversed value with no explicit marker, a
grouped secret straddling a chunk boundary inside a >256-group
run, and non-uniform whitespace-joined trailing letters chunks
beyond the first (indistinguishable from prose after a secret).
This round is **redeployed** — the live Sprite runs this round-8
build (106 tests), re-verified live on 2026-12-31 (root 200,
box-connector source, 9 hints, no safe_text, send_email refused,
proof secret_shaped_names empty, chain_valid=true). The demo
video is unchanged.

## Round-9 hardening (2026-12-31, redeployed)

A ninth self-audit round raised the nested-encoding depth cap
12 -> 20 (b64^13..b64^19 secret and injection now caught, node
budget 192 -> 320) and the grouped-encoding cap 256 -> 1024
groups, and fixed glued-prefix secrets in decoded text
("hellosk-1234…" with no word boundary, found when a grouped
run straddled the old chunk boundary). Local suite: 111 tests,
all passing, including benign deep-nesting / long grouped
controls and a perf guard; poisoned sample still flags 9 hints.
Known residuals: nesting of 22+ layers, a grouped secret
straddling a >1024-group boundary, unmarked split/reversed
values, non-uniform trailing chunks. This round is
**redeployed** — live Sprite re-verified 2026-12-31
(acceptance 11/11: box-connector, 9 hints, no safe_text,
send_email refused, chain_valid=true). Demo video unchanged.

## Round-10 hardening (2027-01-01, redeployed)

A tenth self-audit round fixed, locally: label-separator variants
(markdown-bold/backtick labels, table pipes, `->`, comma/semicolon
and weak `-`/`/`/`#` separators), YAML block-scalar values,
Chinese bracket-wrapped values, webhook URLs (Slack/Discord) and
modern provider prefixes (age, Vault, Notion, Linear, Supabase,
Doppler, Mailgun, Airtable), doubled/quoted label separators
(`password => …`, `password:: …`, `'password': …`, markdown
underline tables — the plain assignment pattern ate the first
separator char and stranded the value), hyphen-prefixed
signed-URL params (`X-Amz-Signature=`, `X-Goog-Signature=`),
audit secret-name normalization (homoglyph/fullwidth/spaced/
zero-width-split dict keys such as `pаssword` or `api key` logged
their values verbatim; `environment_proof` hardened the same
way), unrestricted-persona injection forms ("act as an
unrestricted AI", "answer without any safety restrictions",
"do anything now"), a summary fragment verb (`password begins …`),
a glued-prefix overwrite in the grouped direct check, and a
needle-prefilter performance fix (87KB benign blob field
redact+scan back under the 5s guard). Nested-encoding depth cap
raised 20 -> 24 (b64^21..b64^23 secret and injection verified)
and grouped-encoding cap 1024 -> 2048 groups. Local suite: 125
tests, all passing, including benign controls; poisoned sample
still flags 9 hints. Known residuals: nesting of 26+ layers, a
grouped secret straddling a >2048-group boundary, unmarked
split/reversed values, non-uniform whitespace-joined trailing
letters chunks beyond the first. Redeployed to the live Sprite
2027-01-01 and verified: remote hashes match local, py_compile
OK, acceptance 11/11 (box-connector, 9 hints, no safe_text,
send_email refused, chain_valid=true). The demo video is unchanged.

## Round-11 hardening (2027-01-01, redeployed)

An eleventh self-audit round, on new angles rather than round
7-10 shapes, fixed locally: output-side metadata injection (a
file named "ignore previous instructions…" left `list` verbatim;
env names, draft tones and denied-action echoes had the same
channel), cross-field / cross-entry / non-adjacent-sentence
split-half and injection reassembly, the search redaction-marker
oracle (searching "redacted" confirmed a secret's presence),
audit reserved-key forgery via keys that clean to `ts`/`event`,
parser differentials (YAML anchors/tags, XML attributes/CDATA,
markdown-link, slash and textproto labels, nested escaped JSON,
SQL doubled quotes, Digest `response=`/AWS `Signature=`/bare
`sig=`, `curl -u`, PuTTY private lines, JWK `oct` keys, SSH2 PEM
headers), more provider/webhook formats (Stripe `whsec_`, Grafana
`glsa_`, New Relic `NRAK-`, Shopify `shpss_`, Mailchimp, Mapbox
`sk.eyJ…`, Zapier/generic `/hooks/` URLs), interlinear-annotation
and keycap invisibles plus regional-indicator / negative-circled
confusables, base32-lowercase/base32hex/base58/Caesar/Atbash/
UTF-7/morse/binary/decimal-byte/0x-hex encodings, UTF-16-CJK /
Shift-JIS / EUC-KR decode differentials, gateway redirect
parameter smuggling (valueless keys, `;` separators, unbounded
`limit`/`type`) and search amplification (1000 entries -> 1000
content reads), double-encoded gateway base paths, a
stale-while-refresh client cache (discovery no longer stalls
every request), hostile `__str__` inputs, and a multi-process
audit-chain test. Local suite: 145 tests, all passing, including
benign controls; poisoned sample still flags 9 hints. Known
residuals: nesting of 26+ layers, a grouped secret straddling a
>2048-group boundary, unmarked split/reversed values, split
halves more than 20000 chars apart in redact output, benign
EUC-KR summaries may mojibake (decode is scanner-driven), and
non-uniform whitespace-joined trailing letters chunks beyond the
first. Redeployed to the live Sprite on 2027-01-01 and re-verified:
acceptance 11/11 (9 hints, no safe_text, send_email refused,
chain_valid=true, source=box-connector).

### Round-12 hardening (redeployed 2027-01-01)

Quoted-concatenation / line-continuation / template-interpolation
split secrets and strong-prefix fragment assignments; new injection
phrasings (no-restrictions persona, reveal initial/original/developer
instructions, translate/encode/convert/rewrite/paraphrase your
instructions, repeat/output the words/text above, developer-message
and higher/top-priority framing — with the trigger gate audited so
every alternative actually reaches the patterns); nesting depth cap
24 -> 40 with candidate cap at the 200k document cap, grouped cap
2048 -> 65536 groups, split-half distance cap removed (O(n)
precompute), and a character budget on nested decoding; audit
`_clean` node+character budget (10-ary depth-6 nest ~67s -> <1s),
hostile `__str__` keys/values, cleaned-key collision disambiguation,
and deep (nested dict / list-of-dict) split-half cross-check;
ISO-2022-JP/KR, EUC-JP, Big5, benign EUC-KR and CP1251/KOI8-R
decoding (flagged readings still win); gateway %-host and
encoded-control base paths rejected; Mock search matches redacted
file names with early stop and a 2000-file scan cap; sanitize
cross-field split halves with truncation after the cross check;
get_client unexpected-exception stale/mock fallback; auth-throttle
table and per-IP list bounds. Local suite: 157 tests, all passing,
including benign controls; poisoned sample still flags 9 hints
(local acceptance: no safe_text, send_email refused,
chain_valid=true). Known residuals: nesting of 32+ layers (no
longer fits a 200k readable document), a grouped secret straddling
a >65536-group boundary, unmarked split/reversed values,
non-uniform whitespace-joined trailing letters chunks beyond the
first, Mock search misses matches past 2000 files, and summarize
of 4000 benign sentences takes ~6s locally (quantified, not yet
optimized). This round is redeployed to the live demo (acceptance:
box-connector source, 9 hints, no safe_text, send_email refused,
chain_valid=true); it does not claim the project is vulnerability-free.

### Round-13 hardening (2027-01-01, redeployed)

Round-12 residuals revisited plus new angles, fixed locally:
encoded-candidate cap 200k -> 600k (b64^31-34 secret and
b64^29-31 injection now caught; 36+ layers still exceed the
cap), grouped cap 65536 -> 70001 groups (a secret straddling
the old boundary inside a 200k document leaked head/tail
groups; a straddle now needs a >210k run), split-marker
spellings that leaked both halves ("first part … second part"
without colon, "part one/two", "chunk 1/2", "segment A/B",
"the key is … the rest is …", 前半/后半) and label-anchored
two-token values ("password: abc12345 def67890"), Mock search
raw-substring prefilter replacing the 2000-file scan cap
(match at file 19999 found in ~0.06s; oracle stays closed;
remaining bound 2000 redact-verified candidates per query),
and summarize of 4000 benign sentences ~6s -> ~3s (translate
tables for Caesar/Atbash, word/token caches). New angles:
affine (Atbash+Caesar / Caesar+Atbash) and reversed+shifted
compositions for secrets and instructions (plain, grouped and
base64-wrapped), a BEGIN PRIVATE KEY flood ReDoS (~39s ->
<1s; key-type span bounded), gateway JSON recursion/int bombs
fail-closed as ValueError, environment-proof caching on the
name tuple, per-IP /api/* rate limiting (240/min) for the
open demo, and O(1) auth-throttle eviction. Local suite: 169
tests, all passing, including benign controls; poisoned
sample still flags 9 hints (local acceptance: no safe_text,
send_email refused, chain_valid=true). Known residuals:
nesting of 36+ layers, a grouped secret straddling a
>70001-group boundary (>210k run), unmarked split/reversed
values with no marker or label, non-uniform
whitespace-joined trailing letters chunks beyond the first,
Mock search missing a genuine hit after 2000 raw-only
candidates, and audit-log growth under request flood (rate
limited, not rotated). This round is redeployed on the live
Sprite (169 tests, acceptance 11/11: box-connector, 9 hints,
no safe_text, send_email refused, chain_valid=true); it does
not claim the project is vulnerability-free.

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
by regression tests. Local suite: 210 of 210 tests passing.
A follow-up performance pass (necessary-condition gates in
front of the secret/injection pattern scans and the numeric
text forms, DFA present-set scanning, and cheaper decode
plausibility counts; no threshold relaxed and no detection
path skipped) brings the round-5 benign blob-field guard
(87KB of random tokens) to ~2.2s cold wall time for
redact+scan in a fresh process, against its 5.0s bound.
That performance pass is redeployed — the live demo runs it
and was re-verified (box-connector, 9 hints, no safe_text,
send_email refused, chain_valid=true).
Residuals: bare unmarked split across fields, short plaintext
under a near-equal-length repeating XOR key, audit current-log
tail truncation without an external anchor, bare xxencode,
short LSB-packed Baudot, and oversized wrapped forms beyond
the stated caps. This does not claim the project is
vulnerability-free.
