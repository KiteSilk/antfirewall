#!/usr/bin/env python3
"""Show antfirewall block counters from the live nftables table.

Reads `nft -j list table inet block_anthropic` and prints the packet /
byte counters of the drop rules, so an operator can see how much
Anthropic traffic the ruleset is actually stopping.

Usage: sudo python3 scripts/show-counts.py [family] [table]
Defaults: inet block_anthropic.
"""
import json
import subprocess
import sys


def main() -> int:
    family = sys.argv[1] if len(sys.argv) > 1 else "inet"
    table = sys.argv[2] if len(sys.argv) > 2 else "block_anthropic"
    out = subprocess.run(
        ["nft", "-j", "list", "table", family, table],
        capture_output=True, text=True)
    if out.returncode != 0:
        print(f"nft list failed: {out.stderr.strip()}", file=sys.stderr)
        return 1
    data = json.loads(out.stdout)
    found = False
    for item in data.get("nftables", []):
        rule = item.get("rule")
        if not rule:
            continue
        for expr in rule.get("expr", []):
            counter = expr.get("counter")
            if counter is not None:
                found = True
                print(f"chain {rule.get('chain')}: "
                      f"{counter.get('packets', 0)} packets, "
                      f"{counter.get('bytes', 0)} bytes dropped")
    if not found:
        print("no counters found (ruleset without counter, or no table)")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
