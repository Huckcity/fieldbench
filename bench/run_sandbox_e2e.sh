#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

BIN="$ROOT/target/release/fieldbench"
if [ ! -x "$BIN" ]; then
  echo "Release binary missing: $BIN" >&2
  exit 1
fi

PROXY_PID=""
LISTEN_PID=""
HUB_PID=""
TMP_DB="$(mktemp /tmp/fb-sandbox-hub-XXXXXX.sqlite)"
TMP_OUT="$(mktemp /tmp/fb-sandbox-e2e-XXXXXX.json)"
TMP_LISTEN_LOG="$(mktemp /tmp/fb-stripe-listen-XXXXXX.log)"
TMP_HUB_LOG="$(mktemp /tmp/fb-hub-serve-XXXXXX.log)"
TMP_TRACE_DIR="$(mktemp -d /tmp/fb-lic-gate-XXXXXX)"

cleanup() {
  for pid in "$HUB_PID" "$LISTEN_PID" "$PROXY_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -f "$TMP_DB" "${TMP_DB}-shm" "${TMP_DB}-wal" "$TMP_OUT" "$TMP_LISTEN_LOG" "$TMP_HUB_LOG"
  rm -rf "$TMP_TRACE_DIR"
}
trap cleanup EXIT

if [ -n "${FB_REUSE_PRO_LINK:-}" ]; then
  echo "[sandbox] 1. Reusing existing ALGD Tests sandbox payment links..."
  PLINK_PRO_ID="${FB_REUSE_PRO_ID}"
  PLINK_PRO_URL="${FB_REUSE_PRO_LINK}"
  PRICE_PRO="${FB_REUSE_PRO_PRICE:-price_unused}"
  PLINK_TEAM_ID="${FB_REUSE_TEAM_ID:-plink_team}"
  PLINK_TEAM_URL="${FB_REUSE_TEAM_LINK:-$PLINK_PRO_URL}"
  PRICE_TEAM="${FB_REUSE_TEAM_PRICE:-price_team}"
  PLINK_SITE_ID="${FB_REUSE_SITE_ID:-plink_site}"
  PLINK_SITE_URL="${FB_REUSE_SITE_LINK:-$PLINK_PRO_URL}"
  PRICE_SITE="${FB_REUSE_SITE_PRICE:-price_site}"
else
echo "[sandbox] 1. Creating ALGD Tests sandbox products, prices & payment links..."
PROD_PRO=$(stripe products create --name="Fieldbench Pro (sandbox)" 2>/dev/null | jq -r .id)
PRICE_PRO=$(stripe prices create --product="$PROD_PRO" --currency=usd --unit-amount=49000 -d "recurring[interval]=year" 2>/dev/null | jq -r .id)
PLINK_PRO_JSON=$(stripe payment_links create \
  -d "line_items[0][price]=$PRICE_PRO" \
  -d "line_items[0][quantity]=1" \
  -d "after_completion[type]=redirect" \
  -d "after_completion[redirect][url]=http://127.0.0.1:8787/claim?session_id={CHECKOUT_SESSION_ID}" \
  2>/dev/null)
PLINK_PRO_ID=$(echo "$PLINK_PRO_JSON" | jq -r .id)
PLINK_PRO_URL=$(echo "$PLINK_PRO_JSON" | jq -r .url)

PROD_TEAM=$(stripe products create --name="Fieldbench Team (sandbox)" 2>/dev/null | jq -r .id)
PRICE_TEAM=$(stripe prices create --product="$PROD_TEAM" --currency=usd --unit-amount=199000 -d "recurring[interval]=year" 2>/dev/null | jq -r .id)
PLINK_TEAM_JSON=$(stripe payment_links create \
  -d "line_items[0][price]=$PRICE_TEAM" \
  -d "line_items[0][quantity]=1" \
  -d "after_completion[type]=redirect" \
  -d "after_completion[redirect][url]=http://127.0.0.1:8787/claim?session_id={CHECKOUT_SESSION_ID}" \
  2>/dev/null)
PLINK_TEAM_ID=$(echo "$PLINK_TEAM_JSON" | jq -r .id)
PLINK_TEAM_URL=$(echo "$PLINK_TEAM_JSON" | jq -r .url)

PROD_SITE=$(stripe products create --name="Fieldbench Site (sandbox)" 2>/dev/null | jq -r .id)
PRICE_SITE=$(stripe prices create --product="$PROD_SITE" --currency=usd --unit-amount=690000 -d "recurring[interval]=year" 2>/dev/null | jq -r .id)
PLINK_SITE_JSON=$(stripe payment_links create \
  -d "line_items[0][price]=$PRICE_SITE" \
  -d "line_items[0][quantity]=1" \
  -d "after_completion[type]=redirect" \
  -d "after_completion[redirect][url]=http://127.0.0.1:8787/claim?session_id={CHECKOUT_SESSION_ID}" \
  2>/dev/null)
PLINK_SITE_ID=$(echo "$PLINK_SITE_JSON" | jq -r .id)
PLINK_SITE_URL=$(echo "$PLINK_SITE_JSON" | jq -r .url)
fi

echo "[sandbox]    Pro  link: $PLINK_PRO_ID -> $PLINK_PRO_URL"
echo "[sandbox]    Team link: $PLINK_TEAM_ID -> $PLINK_TEAM_URL"
echo "[sandbox]    Site link: $PLINK_SITE_ID -> $PLINK_SITE_URL"

PLANS_JSON=$(jq -cn \
  --arg p1 "$PLINK_PRO_ID" --arg pr1 "$PRICE_PRO" \
  --arg p2 "$PLINK_TEAM_ID" --arg pr2 "$PRICE_TEAM" \
  --arg p3 "$PLINK_SITE_ID" --arg pr3 "$PRICE_SITE" \
  '{($p1):"pro", ($pr1):"pro", ($p2):"team", ($pr2):"team", ($p3):"site", ($pr3):"site"}')

BUY_LINKS_JSON=$(jq -cn \
  --arg u1 "$PLINK_PRO_URL" --arg u2 "$PLINK_TEAM_URL" --arg u3 "$PLINK_SITE_URL" \
  '{pro:$u1, team:$u2, site:$u3}')

echo "[sandbox] 2. Starting Stripe CLI local proxy on 127.0.0.1:12111..."
node "$HOME/.agents/skills/stripe-sandbox/cli-proxy.mjs" 12111 >/dev/null 2>&1 &
PROXY_PID=$!

echo "[sandbox] 3. Capturing webhook signing secret and starting stripe listen..."
WHSEC=$(stripe listen --print-secret 2>/dev/null)
stripe listen \
  --events checkout.session.completed,customer.subscription.created,customer.subscription.updated,customer.subscription.deleted,invoice.payment_failed \
  --forward-to http://127.0.0.1:8787/api/v1/billing/webhook \
  >"$TMP_LISTEN_LOG" 2>&1 &
LISTEN_PID=$!

echo "[sandbox] 4. Starting release fieldbench serve on 127.0.0.1:8787..."
STRIPE_API="http://127.0.0.1:12111" \
STRIPE_KEY="via-proxy" \
STRIPE_CONTEXT="" \
STRIPE_WEBHOOK_SECRET="$WHSEC" \
FIELDBENCH_PLANS="$PLANS_JSON" \
FIELDBENCH_BUY_LINKS="$BUY_LINKS_JSON" \
"$BIN" serve \
  --bind 127.0.0.1:8787 \
  --db "$TMP_DB" \
  --static "$ROOT/web/dist" \
  --rate-limit-per-min 0 \
  >"$TMP_HUB_LOG" 2>&1 &
HUB_PID=$!

for i in $(seq 1 40); do
  if curl -sf http://127.0.0.1:8787/api/v1/health >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done
curl -sf http://127.0.0.1:8787/api/v1/health | jq '{ok, version, stripe_mode, buy_links}'

echo "[sandbox] 5. Running Playwright desktop+mobile audit + live 4242 sandbox checkout..."
TEST_EMAIL="sandbox-e2e-$(date +%s)@fieldbench.dev"
FB_BASE_URL="http://127.0.0.1:8787" \
FB_SANDBOX_EMAIL="$TEST_EMAIL" \
FB_RUN_STRIPE="1" \
node "$ROOT/bench/verify_live_e2e.mjs" >"$TMP_OUT"

cat "$TMP_OUT" | jq '{ok, desktopOverflows, mobileOverflows, consoleErrors, pageErrors, sessionId, singleUseBlocked, wasmVerifiedTier, shots}'
MINTED_KEY=$(jq -r .mintedKey "$TMP_OUT")
SESSION_ID=$(jq -r .sessionId "$TMP_OUT")

echo "[sandbox] 6. Verifying Stripe-minted Ed25519 key in real release CLI binary..."
FIELDBENCH_ACCEPT_SANDBOX_KEY=1 "$BIN" license verify "$MINTED_KEY" --json | jq '{valid, tier, email: .claims.email, seats: .claims.seats, key_id: .claims.key_id}'

# Prove Pro gate blocks unlicensed MF4 export and unlocks with the sandbox-purchased key!
"$BIN" sim run --scenario normal --duration-ms 500 --out "$TMP_TRACE_DIR/sample.asc" --json >/dev/null
if env -u FIELDBENCH_LICENSE HOME="$TMP_TRACE_DIR" "$BIN" trace convert "$TMP_TRACE_DIR/sample.asc" --to mf4 -o "$TMP_TRACE_DIR/blocked.mf4" >/dev/null 2>&1; then
  echo "FAIL: Unlicensed MF4 export should have been blocked by Pro tier gate!" >&2
  exit 1
else
  echo "[sandbox]    PASS: Unlicensed MF4 export cleanly blocked by Pro tier gate."
fi
FIELDBENCH_ACCEPT_SANDBOX_KEY=1 FIELDBENCH_LICENSE="$MINTED_KEY" "$BIN" trace convert "$TMP_TRACE_DIR/sample.asc" --to mf4 -o "$TMP_TRACE_DIR/unlocked.mf4" --json | jq '{frames, output_format}'
test -s "$TMP_TRACE_DIR/unlocked.mf4"
echo "[sandbox]    PASS: Sandbox-purchased Ed25519 key unlocked MF4 export in real CLI binary!"

echo "[sandbox] 7. Checking billing status active -> canceling sandbox subscription -> verifying webhook revocation..."
sleep 2
STATUS_BEFORE=$(curl -sf "http://127.0.0.1:8787/api/v1/billing/status?email=$TEST_EMAIL")
echo "[sandbox]    Status before cancel: $STATUS_BEFORE"
echo "$STATUS_BEFORE" | jq -e '.active == true and .tier == "pro"' >/dev/null

SUB_ID=$(stripe get "/v1/checkout/sessions/$SESSION_ID" 2>/dev/null | jq -r .subscription)
echo "[sandbox]    Canceling sandbox subscription $SUB_ID..."
stripe delete "/v1/subscriptions/$SUB_ID" --confirm </dev/null >/dev/null 2>&1

REVOKED="false"
for i in $(seq 1 20); do
  sleep 0.5
  STATUS_AFTER=$(curl -sf "http://127.0.0.1:8787/api/v1/billing/status?email=$TEST_EMAIL")
  if echo "$STATUS_AFTER" | jq -e '.active == false and .tier == "free"' >/dev/null 2>&1; then
    REVOKED="true"
    echo "[sandbox]    Status after webhook cancel: $STATUS_AFTER"
    break
  fi
done
if [ "$REVOKED" != "true" ]; then
  echo "FAIL: Subscription cancellation webhook did not flip status to inactive/free!" >&2
  grep -E '\[200\]|\[4|\[5' "$TMP_LISTEN_LOG" || true
  exit 1
fi

echo "[sandbox]    Webhook delivery lines (HTTP status only):"
grep -E 'POST http://127\.0\.0\.1:8787/api/v1/billing/webhook' "$TMP_LISTEN_LOG" || true
echo "[sandbox] ALL LIVE PLAYWRIGHT + STRIPE SANDBOX + CLI + WEBHOOK CHECKS PASSED!"
