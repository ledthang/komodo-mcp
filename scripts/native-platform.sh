#!/usr/bin/env bash
set -euo pipefail

# Confirm both runner and Docker daemon are native, not a remote foreign daemon.
case "$1" in
  amd64) expected='^(x86_64|amd64)$' ;;
  arm64) expected='^(aarch64|arm64)$' ;;
  *) echo "Unsupported architecture" >&2; exit 1 ;;
esac
uname -m | grep -Eq "$expected"
docker info --format '{{.Architecture}}' | grep -Eq "$expected"
