#!/usr/bin/env bash
set -euo pipefail

RC=0
OUT=$(cargo test -p fb-license -p fb-live -p fb-hub -- --nocapture 2>&1) || RC=$?
printf '%s\n' "$OUT"
if [ "$RC" -ne 0 ]; then
  exit "$RC"
fi

PASSED=$(printf '%s\n' "$OUT" | grep -oE '[0-9]+ passed;' | awk '{s+=$1} END {print s+0}')
FAILED=$(printf '%s\n' "$OUT" | grep -oE '[0-9]+ failed;' | awk '{s+=$1} END {print s+0}')

echo "JUDGE_SUMMARY:${PASSED} passed, ${FAILED} failed (Ed25519 licensing + live-key guard + SocketCAN/SLCAN/UDP/TCP/Replay + multi-tenant Hub + WebSocket + Stripe claim/webhook + ALGD legal)"
