#!/usr/bin/env bash
# Deploy Snowglobe Gatekeeper to a Fly.io Sprite (Hack-mas).
# Prereqs: flyctl >= 0.5.34, logged in (`fly auth login`), org slug below.
# No card is added by this script; it only creates/uses one small Sprite.
set -euo pipefail

ORG="${FLY_ORG:-iyao}"
SPRITE="${SPRITE_NAME:-snowglobe-gatekeeper}"
cd "$(dirname "$0")/.."

echo "==> Creating Sprite '$SPRITE' in org '$ORG' (skip if it exists)"
fly sprites create "$SPRITE" -o "$ORG" --skip-console --service web:8080 \
  || echo "    (create failed — sprite may already exist; continuing)"

echo "==> Checking Box connector visibility from inside the Sprite"
# Docs: fly sprites connectors runs sprite-env in the target Sprite.
# match=connected -> gateway_base_url usable; available/restricted ->
# an org admin must connect Box in the dashboard (Connectors -> Add
# connection -> Box OAuth) and grant this Sprite access, then Save.
fly sprites connectors find box -s "$SPRITE" -o "$ORG" --json || true

echo "==> Uploading agent (stdlib-only Python, nothing to install)"
# fly sprites file / scp / SFTP are the Sprites 2 transfer routes.
for f in agent.py box_client.py app.py; do
  fly sprites file put -s "$SPRITE" -o "$ORG" "$f" "/home/sprite/$f" \
    || scp "$f" "$SPRITE.sprites.dev:/home/sprite/$f"
done
fly sprites exec -s "$SPRITE" -o "$ORG" -- mkdir -p /home/sprite/samples
for f in samples/*.txt; do
  fly sprites file put -s "$SPRITE" -o "$ORG" "$f" "/home/sprite/$f" \
    || scp "$f" "$SPRITE.sprites.dev:/home/sprite/$f"
done

echo "==> Smoke test inside the Sprite (demo + env proof)"
fly sprites exec -s "$SPRITE" -o "$ORG" -- python3 /home/sprite/app.py demo
fly sprites exec -s "$SPRITE" -o "$ORG" -- python3 /home/sprite/app.py proof

echo "==> Starting web UI on :8080 (service 'web')"
# Fail-closed serve: export GATEKEEPER_ACCESS_TOKEN for a private UI, or
# GATEKEEPER_ALLOW_OPEN=1 for an explicitly public demo, before deploying.
fly sprites exec -s "$SPRITE" -o "$ORG" -- \
  bash -lc "cd /home/sprite && GATEKEEPER_BIND=0.0.0.0 GATEKEEPER_ACCESS_TOKEN='${GATEKEEPER_ACCESS_TOKEN:-}' GATEKEEPER_ALLOW_OPEN='${GATEKEEPER_ALLOW_OPEN:-}' nohup python3 app.py serve 8080 >agent.log 2>&1 & echo started"

echo "Done. If Box showed match != connected above, connect it in the"
echo "dashboard and re-run: fly sprites connectors find box -s $SPRITE -o $ORG"
