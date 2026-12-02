#!/usr/bin/env bash
set -euo pipefail

cargo test -p fb-codec -- --nocapture

if [ -f bench/oracle_codec.py ]; then
  if [ -x .tools/venv/bin/python ]; then
    PY="$(cd .tools/venv/bin && pwd)/python"
  elif [ -x ../../.tools/venv/bin/python ]; then
    PY="$(cd ../../.tools/venv/bin && pwd)/python"
  elif [ -x /home/adam/dev/fieldbench/.tools/venv/bin/python ]; then
    PY="/home/adam/dev/fieldbench/.tools/venv/bin/python"
  else
    PY="python3"
  fi
  "$PY" bench/oracle_codec.py
fi
