#!/usr/bin/env bash
# Thin wrapper kept for older instructions. The logic lives in install.py.
exec python3 "$(dirname "$0")/install.py" "$@"
