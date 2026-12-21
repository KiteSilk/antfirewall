#!/usr/bin/env python3
"""antfirewall host updater (nftables). Run hourly via the systemd
timer shipped alongside.

Each run: regenerate dist/ with generate.py (skip with
--skip-generate), validate with `nft --check`, back up the loaded
`inet block_anthropic` table, apply the new file, verify. On failure
after the backup step, roll back to the backup and exit non-zero.
A lock file prevents overlapping runs; backups are pruned to the
newest --keep entries; --dry-run stops after validation.

Standard library only; run as root.
Exit codes: 0 ok, 2 validation failed (nothing applied),
3 apply/verify failed and rollback succeeded, 4 rollback failed.
"""

from __future__ import annotations

import argparse
import fcntl
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

TABLE_FAMILY = "inet"
TABLE_NAME = "block_anthropic"


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def log(msg: str) -> None:
    print(f"[antfirewall-update] {msg}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="antfirewall host updater (nftables)")
    ap.add_argument("--repo", default="/opt/antfirewall", help="repo checkout (default /opt/antfirewall)")
    ap.add_argument("--nft-file", default=None, help="ruleset file (default <repo>/dist/anthropic.nft)")
    ap.add_argument("--state-dir", default="/var/lib/antfirewall")
    ap.add_argument("--nft-bin", default="nft")
    ap.add_argument("--skip-generate", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="generate + validate only")
    ap.add_argument("--keep", type=int, default=24, help="backups to keep (default 24)")
    args = ap.parse_args()

    repo = Path(args.repo)
    nft_file = Path(args.nft_file) if args.nft_file else repo / "dist" / "anthropic.nft"
    state = Path(args.state_dir)
    (state / "backups").mkdir(parents=True, exist_ok=True)

    lock_path = state / "update.lock"
    lock_fd = open(lock_path, "w")
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("another run holds the lock; exiting")
        return 0

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")

    if not args.skip_generate:
        gen = run([sys.executable, str(repo / "generate.py"), "--out", str(repo / "dist")],
                  cwd=str(repo))
        if gen.returncode != 0:
            log(f"generate.py failed: {gen.stderr.strip()[:500]}")
            return 2
        log("regenerated dist/")

    if not nft_file.is_file() or nft_file.stat().st_size == 0:
        log(f"ruleset file missing or empty: {nft_file}")
        return 2

    check = run([args.nft_bin, "--check", "--file", str(nft_file)])
    if check.returncode != 0:
        log(f"nft --check failed, nothing applied: {check.stderr.strip()[:500]}")
        return 2
    log("nft --check passed")

    if args.dry_run:
        log("dry-run: stopping before backup/apply")
        return 0

    # Backup current table (its absence is a valid state, recorded as such).
    backup = state / "backups" / f"{stamp}.nft"
    cur = run([args.nft_bin, "list", "table", TABLE_FAMILY, TABLE_NAME])
    had_table = cur.returncode == 0
    if had_table:
        backup.write_text(cur.stdout)
        log(f"backed up current table to {backup}")
    else:
        backup.write_text("")
        log("no existing table to back up")

    def rollback() -> bool:
        run([args.nft_bin, "delete", "table", TABLE_FAMILY, TABLE_NAME])
        if not had_table:
            return True
        rb = run([args.nft_bin, "--file", str(backup)])
        return rb.returncode == 0

    applied = run([args.nft_bin, "--file", str(nft_file)])
    verify = run([args.nft_bin, "list", "table", TABLE_FAMILY, TABLE_NAME])
    ok = (applied.returncode == 0 and verify.returncode == 0
          and "anthropic_v4" in verify.stdout)
    if not ok:
        detail = (applied.stderr or verify.stderr).strip()[:500]
        log(f"apply/verify failed: {detail}")
        if rollback():
            log("rollback succeeded; previous state restored")
            return 3
        log("ROLLBACK FAILED - inspect the host firewall manually")
        return 4

    log("applied and verified")

    backups = sorted((state / "backups").glob("*.nft"))
    for old in backups[:-args.keep] if args.keep > 0 else []:
        old.unlink()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
