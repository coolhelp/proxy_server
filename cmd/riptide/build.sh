#!/usr/bin/env bash
set -e  # stop on first error (optional but handy)

# ── Locate the directory that holds *this* script ──
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# If you want all later relative paths to be anchored here,
# just cd once:
cd "$SCRIPT_DIR"

# Or keep the variable and prefix paths with it; both patterns
# are common. I'll show the cd‑once version for simplicity.

# ── Cross‑compile settings ──
export GOARCH=amd64
export GOOS=linux

# Ensure the build directory exists
mkdir -p build

# Build the binary
go build -o build/riptide

# Clean up (optional)
unset GOARCH GOOS
echo "DONE"
