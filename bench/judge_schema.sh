#!/usr/bin/env bash
set -euo pipefail

cargo test -p fb-schema -- --nocapture

if [ -f bench/oracle_schema.py ]; then
  if [ -x ".tools/venv/bin/python" ]; then
    PYTHON=".tools/venv/bin/python"
  elif [ -x "/home/adam/dev/fieldbench/.tools/venv/bin/python" ]; then
    PYTHON="/home/adam/dev/fieldbench/.tools/venv/bin/python"
  else
    PYTHON="python3"
  fi
  "$PYTHON" bench/oracle_schema.py
fi
