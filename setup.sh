#!/usr/bin/env bash
set -euo pipefail

###############################################################################
# setup.sh — Install project dependencies
#
# Add your install commands below (e.g., npm install, pip install, cargo build).
# This script is run once before grading to set up the environment.
###############################################################################

# Decompress block fixtures if not already present
for gz in fixtures/blocks/*.dat.gz; do
  dat="${gz%.gz}"
  if [[ ! -f "$dat" ]]; then
    echo "Decompressing $(basename "$gz")..."
    gunzip -k "$gz"
  fi
done

# Install Python dependencies (none currently, but good practice)
# pip install -r requirements.txt

# Install Node.js dependencies
if [[ -f "web/package.json" ]]; then
  echo "Installing web dependencies..."
  (cd web && npm install)
fi

echo "Setup complete"
