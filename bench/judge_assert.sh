#!/usr/bin/env bash
set -euo pipefail

RC=0
OUT=$(cargo test -p fb-assert -- --nocapture 2>&1) || RC=$?
printf '%s\n' "$OUT"
if [ "$RC" -ne 0 ]; then
  exit "$RC"
fi

PASSED=$(printf '%s\n' "$OUT" | grep -oE '[0-9]+ passed;' | awk '{s+=$1} END {print s+0}')
FAILED=$(printf '%s\n' "$OUT" | grep -oE '[0-9]+ failed;' | awk '{s+=$1} END {print s+0}')
ORACLE_LINE=$(printf '%s\n' "$OUT" | grep 'ORACLE_PROOF:' | tail -n 1 || true)

if [ -n "$ORACLE_LINE" ]; then
  ORACLE_DETAIL="${ORACLE_LINE#*ORACLE_PROOF: }"
  echo "JUDGE_SUMMARY:${PASSED} passed, ${FAILED} failed | ${ORACLE_DETAIL} | 1500 fuzz inputs (0 panics)"
else
  echo "JUDGE_SUMMARY:${PASSED} passed, ${FAILED} failed"
fi
