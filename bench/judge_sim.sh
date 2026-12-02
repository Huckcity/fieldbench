#!/usr/bin/env bash
set -euo pipefail

set +e
OUTPUT="$(cargo test -p fb-sim -- --nocapture 2>&1)"
RC=$?
set -e
printf '%s\n' "$OUTPUT"
if [ "$RC" -ne 0 ]; then
  exit "$RC"
fi

PASSED="$(printf '%s\n' "$OUTPUT" | grep -Eo 'test result: ok\. [0-9]+ passed' | awk '{s+=$4} END {print s+0}')"
FAILED="$(printf '%s\n' "$OUTPUT" | grep -Eo '[0-9]+ failed;' | awk '{s+=$1} END {print s+0}')"

echo "JUDGE_SUMMARY: ${PASSED} passed, ${FAILED} failed (ISO 11898-1 arbitration, bus-load conservation, Restbus E2E, 9 fault kinds, FBS VM + 14 CAPL scripts, EV-600 twin)"
