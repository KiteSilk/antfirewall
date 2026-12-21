#!/usr/bin/env bash
# antfirewall - one-line bootstrap installer.
#
#   curl -fsSL https://raw.githubusercontent.com/KiteSilk/antfirewall/main/scripts/bootstrap.sh | sudo bash
#   curl -fsSL ... | sudo bash -s -- --with-updater
#
# Clones (or updates) the repository at /opt/antfirewall and runs
# install.sh there, passing through any arguments. install.sh itself
# validates the ruleset, backs up the current table and rolls back on
# failure.
set -euo pipefail

REPO_URL="https://github.com/KiteSilk/antfirewall.git"
TARGET="/opt/antfirewall"

if [[ $EUID -ne 0 ]]; then
    echo "bootstrap: run as root (sudo)" >&2
    exit 1
fi

if [[ -d "$TARGET/.git" ]]; then
    git -C "$TARGET" pull --ff-only
else
    git clone --depth 1 "$REPO_URL" "$TARGET"
fi

exec bash "$TARGET/install.sh" "$@"
