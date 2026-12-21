#!/usr/bin/env bash
# antfirewall - one-command install for an nftables host.
#
#   sudo bash install.sh                regenerate, validate, back up, apply
#   sudo bash install.sh --use-dist     apply the shipped dist/ as-is
#   sudo bash install.sh --with-updater also install the hourly systemd timer
#   bash install.sh --check             validate only (no root, no changes)
#
# On apply/verify failure the previous table is restored from the
# backup taken at the start of the run. Backups live in
# /var/lib/antfirewall/backups (override with CFW_STATE_DIR).
set -euo pipefail

cd "$(dirname "$0")"
USE_DIST=0; WITH_UPDATER=0; CHECK_ONLY=0
for a in "$@"; do
  case "$a" in
    --use-dist) USE_DIST=1 ;;
    --with-updater) WITH_UPDATER=1 ;;
    --check) CHECK_ONLY=1 ;;
    *) echo "unknown option: $a" >&2; exit 2 ;;
  esac
done

STATE_DIR="${CFW_STATE_DIR:-/var/lib/antfirewall}"
BACKUP_DIR="$STATE_DIR/backups"
NFT_FILE="dist/anthropic.nft"

command -v nft >/dev/null || { echo "nft not found (install nftables first)" >&2; exit 1; }

if [ "$USE_DIST" -eq 0 ]; then
  command -v python3 >/dev/null || { echo "python3 not found" >&2; exit 1; }
  python3 generate.py
fi
[ -s "$NFT_FILE" ] || { echo "missing or empty $NFT_FILE" >&2; exit 1; }

nft --check --file "$NFT_FILE"
echo "nft --check passed"
[ "$CHECK_ONLY" -eq 1 ] && { echo "check-only: nothing applied"; exit 0; }

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo) to apply" >&2; exit 1; }
mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP="$BACKUP_DIR/$STAMP.nft"
HAD_TABLE=0
if nft list table inet block_anthropic >/dev/null 2>&1; then
  nft list table inet block_anthropic > "$BACKUP"
  HAD_TABLE=1
  echo "previous table backed up to $BACKUP"
else
  : > "$BACKUP"
  echo "no existing block_anthropic table"
fi

rollback() {
  echo "apply failed - rolling back" >&2
  nft delete table inet block_anthropic 2>/dev/null || true
  if [ "$HAD_TABLE" -eq 1 ]; then nft --file "$BACKUP"; fi
  echo "rolled back; see $BACKUP" >&2
  exit 3
}

nft --file "$NFT_FILE" || rollback
nft list table inet block_anthropic | grep -q anthropic_v4 || rollback
echo "applied and verified: table inet block_anthropic is live"
echo "drop counts: sudo python3 scripts/show-counts.py"

if [ "$WITH_UPDATER" -eq 1 ]; then
  if [ "$PWD" != "/opt/antfirewall" ]; then
    echo "--with-updater expects the checkout at /opt/antfirewall (now: $PWD); skipping" >&2
  elif command -v systemctl >/dev/null; then
    cp updater/antfirewall-update.service updater/antfirewall-update.timer /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now antfirewall-update.timer
    echo "hourly updater enabled (antfirewall-update.timer)"
  else
    echo "systemctl not found; updater not installed" >&2
  fi
fi
