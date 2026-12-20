#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
umask 077
if [ ! -x .venv/bin/python ]; then python3 -m venv .venv; fi
if ! cmp -s requirements.txt .venv/mnemorvus-requirements; then
  .venv/bin/python -m pip install -r requirements.txt
  cp requirements.txt .venv/mnemorvus-requirements
fi
echo 'Open http://127.0.0.1:8501 in your browser. Press Ctrl+C to stop.'
exec .venv/bin/python server.py
