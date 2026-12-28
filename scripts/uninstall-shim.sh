#!/usr/bin/env bash
set -euo pipefail

# Remove locally built macOS shim or Linux Wine/WSL2 runner directories without touching installed apps.
for dir in \
  "${WORKBUDDY_TURING_SHIM_DIR:-$HOME/.local/share/opencode-workbuddy-auth-plus-shim}" \
  "${WORKBUDDY_AI_TURING_SHIM_DIR:-$HOME/.local/share/opencode-workbuddy-auth-plus-ai-shim}"; do
  if [[ -d "$dir" ]]; then
    rm -rf "$dir"
    echo "Removed shim directory: $dir"
  else
    echo "Nothing to remove: $dir does not exist."
  fi
done
