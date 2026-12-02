#!/usr/bin/env bash
# Runs the rotator's integration tests: creates the test secret in a local
# Secrets Store, starts the Worker as wrangler.toml has it under `wrangler
# dev`, runs the tests against it, and stops it. All keys and tokens are made
# up and thrown away afterwards.
#
# The rotator's state is a Durable Object, so there is nothing to seed from the
# CLI: each test clears it over the `fetch` handler a `stand-ins` build has for
# exactly that, then drives the rotator one cron turn at a time.
set -euo pipefail
cd "$(dirname "$0")/.."

STORE=00000000000000000000000000000000
PERSIST=.wrangler/integration
LOG=${CLOUDFLARE_STS_CRON_LOG:-$PWD/.wrangler/integration.log}
trap '[ -n "${DEV:-}" ] && kill "$DEV" 2>/dev/null; wait 2>/dev/null || true' EXIT

rm -rf "$PERSIST" && mkdir -p "$PERSIST"

# --value= keeps a value's leading dashes from being read as a flag.
wrangler secrets-store secret create "$STORE" \
  --name cloudflare-rotator-token \
  --scopes workers \
  --value=test-rotator-token \
  --persist-to "$PERSIST" >/dev/null

wrangler dev --persist-to "$PERSIST" --test-scheduled >"$LOG" 2>&1 &
DEV=$!
for _ in $(seq 120); do
  curl -s -o /dev/null "http://127.0.0.1:8792/__scheduled" && break
  kill -0 "$DEV" 2>/dev/null || { cat "$LOG"; exit 1; }
  sleep 1
done

# One at a time: the tests share one stand-in and one Durable Object, and each
# clears it on the way in.
CLOUDFLARE_STS_CRON_LOG="$LOG" cargo test --features integration --test integration -- --test-threads=1 "$@"
