# Submission draft (do not submit until owner approves)

**Name:** Snowglobe Gatekeeper

**One-liner:** A personal agent on a Fly.io Sprite that reads your Box
files through a Sprites connector — and is built so a poisoned document
can't make it leak or act: the token never enters the Sprite, documents
are treated as data not instructions, and only allowlisted actions run.

**Description (2 sentences):** Snowglobe Gatekeeper summarizes, searches
and drafts replies from Box files via the connector gateway, with no
Authorization header and no credential on the Sprite. Every document is
injection-scanned and secret-redacted, send/delete/pay are denied by
default, and each decision lands in a hash-chained audit log — demo
included: a poisoned doc tries to exfiltrate a key and gets flagged,
redacted and refused.

**Checklist before submitting**
- [ ] Code link: https://github.com/YA0King/snowglobe-gatekeeper — repo creation via connector 403, needs browser/Codespace creation then push (local git ready, main branch)
- [x] Demo video: ~/workspace/fly-hackmas/demo/snowglobe-demo.mp4 (56s, burned subtitles, Kokoro narration, real live-Sprite API responses; web UI source=mock sample files labelled, Box verified separately)
- [ ] Demo posted: Reddit draft in SHARE-POST.md, not posted yet (owner approval)
- [x] Runs on a Sprite: https://snowglobe-gatekeeper-canml.sprites.app public, /api/proof secret_shaped=[] holds_connector_key=false (2026-12-27)
- [x] Uses ≥1 connector: Box connected in dashboard, `sprite-env connectors find box` = connected, real Box files meeting-notes.txt + poisoned-doc.txt listed/summarized live 2026-12-27 (injection flagged, token redacted, env proof secret_shaped=[])
- [ ] Deadline: before midnight PST, Jan 1, 2027 (aim Dec 31)
