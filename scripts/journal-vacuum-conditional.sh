#!/usr/bin/env bash
# journal-vacuum-conditional.sh
# Delete journalctl logs older than 5 hours, but ONLY if total journal size > 500 MB.
# Usage (as root): ./journal-vacuum-conditional.sh [THRESHOLD_MB] [AGE]
# Defaults: THRESHOLD_MB=500, AGE=5h

set -euo pipefail

THRESHOLD_MB="${1:-500}"
AGE="${2:-5h}"

if (( EUID != 0 )); then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

bytes_of_dir() { [ -d "$1" ] && du -sb "$1" 2>/dev/null | awk '{print $1}' || echo 0; }
journal_usage_bytes() {
  local a b
  a=$(bytes_of_dir /var/log/journal)
  b=$(bytes_of_dir /run/log/journal)
  echo $((a + b))
}

threshold_bytes=$(( THRESHOLD_MB * 1024 * 1024 ))
current_bytes=$(journal_usage_bytes)

human() { numfmt --to=iec --suffix=B "$1" 2>/dev/null || echo "$1 B"; }

echo "Current journal size: $(human "$current_bytes")  |  Threshold: $(human "$threshold_bytes")"

if (( current_bytes > threshold_bytes )); then
  echo "Threshold exceeded → rotating and vacuuming entries older than ${AGE} ..."
  # Ensure the active journal is rotated so older data can be vacuumed
  journalctl --rotate
  journalctl --vacuum-time="${AGE}"
  echo "Done. New usage:"
  journalctl --disk-usage --no-pager || true
else
  echo "Threshold not exceeded → nothing to do."
fi
