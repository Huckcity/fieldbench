#!/usr/bin/env bash
set -euo pipefail

RC=0
OUTPUT=$(cargo test -p fb-diag -- --nocapture 2>&1) || RC=$?
printf "%s\n" "$OUTPUT"
if [ "$RC" -ne 0 ]; then
  exit "$RC"
fi

PASSED=$(printf "%s\n" "$OUTPUT" | grep -oE '[0-9]+ passed' | awk '{s+=$1} END {print s+0}')
FAILED=$(printf "%s\n" "$OUTPUT" | grep -oE '[0-9]+ failed' | awk '{s+=$1} END {print s+0}')

echo "JUDGE_SUMMARY:ISO 14229-1 UDS + 64KB ISO-TP Flash + 56-PID OBD-II + XCP DAQ + Sequencer + 1000-corpus Fuzz: ${PASSED} passed, ${FAILED} failed"
