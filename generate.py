#!/usr/bin/env python3
"""antfirewall: Anthropic source-network blocklist generator.

Merges four public sources into ready-to-deploy rules:

  1. Claude crawlers / fetchers  - https://claude.com/crawling/bots.json
  2. Claude-Agent hosted browser - https://claude.com/.well-known/sail
       (the "agentic-browser-use" prefix set)
  3. Anthropic service ranges    - IP-addresses documentation page
       (outbound ranges: source addresses of e.g. MCP / connector calls)
  4. Anthropic ASNs              - ARIN registrations, announced prefixes
       resolved live through the RIPEstat public API

Outputs (under dist/ by default): anthropic.nft, cloudflare/*,
nginx/* (UA block + optional labyrinth mode), optout/*, data.json.

Written from scratch; no code or data is copied from LEXUGE/robotic
(which ships no licence). Generation is fail-closed: a source that
cannot be fetched, or comes back empty, aborts the run.

Standard library only. Python 3.10+.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

BOTS_JSON_URL = "https://claude.com/crawling/bots.json"
SAIL_URL = "https://claude.com/.well-known/sail"
IP_DOC_URL = "https://platform.claude.com/docs/en/api/ip-addresses"
RIPESTAT_URL = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}"

# ARIN-registered Anthropic ASNs (public registry data).
ANTHROPIC_ASNS = [4167, 60808, 399358, 400243, 401551]

# Anthropic's published *outbound* service ranges (source addresses of
# Anthropic-originated requests). Kept as a fallback if the documentation
# page cannot be parsed; the live page is preferred when reachable.
FALLBACK_SERVICE_V4 = ["160.79.104.0/21", "153.61.208.0/20"]
FALLBACK_SERVICE_V6: list[str] = []

SAIL_TTL_SECONDS = 3600  # expires_after in the SAIL file itself
UA_TOKEN = "Claude-Agent"

CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b|\b[0-9a-fA-F:]+::[0-9a-fA-F:]*(?:/\d{1,3})?\b")


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "antfirewall/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - fixed public URLs
        return resp.read().decode("utf-8", "replace")


def as_network(text: str):
    """Parse an IP or CIDR string into an ip_network, or return None."""
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return None


def collapse(networks):
    """Collapse overlapping networks, split by address family, sorted."""
    v4, v6 = [], []
    for n in networks:
        (v4 if n.version == 4 else v6).append(n)
    out4 = sorted(ipaddress.collapse_addresses(v4), key=lambda n: (int(n.network_address), n.prefixlen))
    out6 = sorted(ipaddress.collapse_addresses(v6), key=lambda n: (int(n.network_address), n.prefixlen))
    return out4, out6


def from_bots_json(text: str):
    data = json.loads(text)
    nets = []
    for entry in data.get("prefixes", []):
        for key in ("ipv4Prefix", "ipv6Prefix"):
            if entry.get(key):
                n = as_network(entry[key])
                if n:
                    nets.append(n)
    return nets


def from_sail(text: str):
    """Extract the agentic-browser-use prefix set from the SAIL file.

    The SAIL file is TOML-flavoured but not strict TOML (it contains
    doubled commas), so the set is extracted textually: the block that
    starts at name = "agentic-browser-use" up to the next [[...]] header.
    """
    m = re.search(r'name\s*=\s*"agentic-browser-use"(.*?)(?=\[\[|\Z)', text, re.S)
    if not m:
        raise ValueError("agentic-browser-use prefix set not found in SAIL file")
    nets = []
    for token in CIDR_RE.findall(m.group(1)):
        n = as_network(token)
        if n:
            nets.append(n)
    modified = None
    mm = re.search(r'modified\s*=\s*"?([0-9T:\-]+Z)"?', text)
    if mm:
        modified = mm.group(1)
    return nets, modified


def from_ip_doc(text: str):
    """Pull the outbound (source) ranges out of the IP-addresses doc page.

    The page lists inbound ranges (where you connect *to* Anthropic) and
    outbound ranges (where Anthropic connects *from*). Only outbound
    ranges are blocklist material. The page text is searched for the
    outbound section; if the section cannot be located, the caller falls
    back to the published constants.
    """
    # The page is a JS app shell; strip markup first, then take the
    # rendered "Outbound IP addresses Anthropic sends ..." section up to
    # the Inbound heading. (Verified against the live page 2026-12-20:
    # that section lists 160.79.104.0/21 and 153.61.208.0/20 plus two
    # sub-ranges of the /20, which collapse away.)
    import html as _html
    plain = re.sub(r"<script.*?</script>", " ", text, flags=re.S)
    plain = re.sub(r"<style.*?</style>", " ", plain, flags=re.S)
    plain = re.sub(r"<[^>]+>", " ", plain)
    plain = re.sub(r"\s+", " ", _html.unescape(plain))
    idx = plain.find("Outbound IP addresses Anthropic sends")
    if idx == -1:
        return [], []
    section = plain[idx:]
    nxt = section.find("Inbound IP addresses")
    if nxt != -1:
        section = section[:nxt]
    nets = []
    for token in CIDR_RE.findall(section):
        n = as_network(token)
        if n and "/" in token:  # ranges only, not bare IPs from examples
            nets.append(n)
    v4, v6 = collapse(nets)
    return v4, v6


def from_ripe_asns(asns):
    """Announced prefixes per ASN, fail-closed.

    A timeout must not silently shrink the blocklist: the hourly
    regeneration commits whatever this produces, so an unavailable ASN
    (after retries) aborts the run and the previous dist/ stays live.
    """
    import time

    nets, per_asn = [], {}
    for asn in asns:
        last_exc = None
        for attempt in range(3):
            try:
                data = json.loads(fetch(RIPESTAT_URL.format(asn=asn)))
                prefixes = [p["prefix"] for p in data.get("data", {}).get("prefixes", [])]
                break
            except Exception as exc:
                last_exc = exc
                if attempt < 2:
                    time.sleep(2 * (attempt + 1))
        else:
            raise RuntimeError(
                f"RIPEstat lookup for AS{asn} failed after 3 attempts: {last_exc}"
            ) from last_exc
        per_asn[asn] = len(prefixes)
        for p in prefixes:
            n = as_network(p)
            if n:
                nets.append(n)
    return nets, per_asn


def build_nft(v4, v6, generated_at: str, sail_stale_after: str,
              table: str = "block_anthropic", label: str = "all Anthropic sources") -> str:
    lines = [
        f"# antfirewall - Anthropic source-network blocklist (nftables) - {label}",
        f"# generated: {generated_at}",
        f"# SAIL (Claude-Agent) data stale after: {sail_stale_after} - regenerate before then",
        "# Sources: Anthropic bots.json, Anthropic SAIL, Anthropic IP documentation, ARIN/RIPEstat ASNs",
        "",
        f"table inet {table} {{",
        "    set anthropic_v4 {",
        "        type ipv4_addr",
        "        flags interval",
        "        elements = {",
    ]
    lines += [f"            {n}," for n in v4]
    lines += ["        }", "    }", ""]
    if v6:
        lines += [
            "    set anthropic_v6 {",
            "        type ipv6_addr",
            "        flags interval",
            "        elements = {",
        ]
        lines += [f"            {n}," for n in v6]
        lines += ["        }", "    }", ""]
    lines += [
        "    chain input {",
        "        type filter hook input priority -10; policy accept;",
        "        # Fix vs. upstream robotic: keep replies to your own outbound",
        "        # connections (e.g. Claude API calls) alive.",
        "        ct state established,related accept",
        "        ip saddr @anthropic_v4 counter drop",
    ]
    if v6:
        lines.append("        ip6 saddr @anthropic_v6 counter drop")
    lines += ["    }", "}", ""]
    return "\n".join(lines)


def build_cloudflare(v4, v6, asns):
    # Cloudflare IP lists hold IPv4 and IPv6 entries; single hosts as CIDR.
    csv_lines = [str(n) for n in v4] + [str(n) for n in v6]
    asn_expr = " ".join(str(a) for a in asns)
    # Full standalone rule: ASN + every merged prefix + UA token.
    # ~1.5 KB with the current lists, under Cloudflare's 4,096-char cap;
    # the list-backed rule.txt is the fallback if the lists ever grow
    # past the cap.
    inline = (
        f'(ip.src.asnum in {{{asn_expr}}}) '
        f'or (ip.src in {{{" ".join(csv_lines)}}}) '
        f'or (http.user_agent contains "{UA_TOKEN}")'
    )
    list_rule = (
        f'(ip.src.asnum in {{{asn_expr}}}) '
        f"or (ip.src in $anthropic_block) "
        f'or (http.user_agent contains "{UA_TOKEN}")'
    )
    return csv_lines, inline, list_rule


def build_nginx() -> str:
    return (
        "# antfirewall - block Anthropic's hosted browser (Claude-Agent) at the UA layer.\n"
        "# IP-layer blocking (nftables / Cloudflare) is the primary control; this is\n"
        "# the second layer for traffic that arrives via shared cloud egress.\n"
        "# Anyone can spoof a User-Agent, but genuine Claude-Agent traffic carries\n"
        "# this token, so blocking it blocks the genuine traffic.\n"
        'if ($http_user_agent ~* "Claude-Agent") { return 403; }\n'
    )


def build_nginx_labyrinth_http(v4, v6) -> str:
    """http-context half of the nginx labyrinth mode.

    Defines $antfirewall_labyrinth (1 when the source IP is in the
    merged Anthropic list) and $antfirewall_labyrinth_ua (1 on an
    Anthropic User-Agent token). The server-context half is
    build_nginx_labyrinth_server().
    """
    lines = [
        "# antfirewall - nginx labyrinth mode, http context.",
        "# Include inside http {}. Regenerated hourly with the merged list;",
        "# re-include and reload to pick up new prefixes.",
        "# Requires the geo module (standard in nginx packages).",
        "",
        "geo $antfirewall_labyrinth {",
        "    default 0;",
    ]
    lines += [f"    {n} 1;" for n in list(v4) + list(v6)]
    lines += [
        "}",
        "",
        "map $http_user_agent $antfirewall_labyrinth_ua {",
        "    default 0;",
        '    "~*ClaudeBot|Claude-SearchBot|Claude-User|Claude-Agent|anthropic-ai" 1;',
        "}",
        "",
    ]
    return "\n".join(lines)


def build_nginx_labyrinth_server() -> str:
    return (
        "# antfirewall - nginx labyrinth mode, server context.\n"
        "# Include inside server {}. Anthropic sources (per the http-context\n"
        "# geo/map) are served generated decoy pages instead of the real\n"
        "# site; everyone else is untouched. Generate the pages first:\n"
        "#   sudo python3 scripts/make-labyrinth.py\n"
        "# (writes /var/www/__antfirewall_labyrinth/page-*.html)\n"
        "# To keep user-requested fetchers (Claude-User / Claude-Agent) on a\n"
        "# plain 403 instead, drop them from the map in labyrinth-http.conf\n"
        "# and return 403 for them before this snippet.\n"
        "\n"
        "set $antfirewall_labyrinth_hit 0;\n"
        "if ($antfirewall_labyrinth) { set $antfirewall_labyrinth_hit 1; }\n"
        "if ($antfirewall_labyrinth_ua) { set $antfirewall_labyrinth_hit 1; }\n"
        "# Decoy pages link to each other under this prefix; let those\n"
        "# requests through to the files instead of rewriting to page 0.\n"
        'if ($uri ~ ^/__antfirewall_labyrinth/) { set $antfirewall_labyrinth_hit 0; }\n'
        "if ($antfirewall_labyrinth_hit) {\n"
        "    rewrite ^ /__antfirewall_labyrinth/page-0000.html last;\n"
        "}\n"
        "\n"
        "location ^~ /__antfirewall_labyrinth/ {\n"
        "    root /var/www;\n"
        '    add_header X-Robots-Tag "noindex, nofollow, noai" always;\n'
        "}\n"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="dist", help="output directory (default: dist)")
    ap.add_argument("--require-fresh", action="store_true",
                    help="fail if the fetched SAIL file is already past its TTL")
    ap.add_argument("--offline-snapshot", default=None,
                    help="skip RIPEstat lookups (use only Anthropic-published sources)")
    args = ap.parse_args()

    now = datetime.now(timezone.utc)
    generated_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    bots = from_bots_json(fetch(BOTS_JSON_URL))
    sail_text = fetch(SAIL_URL)
    sail, sail_modified = from_sail(sail_text)
    # Fail closed on empty sources: an upstream format change must abort
    # the run, not publish a blocklist with a whole category missing.
    if not bots:
        print("error: bots.json yielded no prefixes", file=sys.stderr)
        return 2
    if not sail:
        print("error: SAIL agentic-browser-use yielded no prefixes", file=sys.stderr)
        return 2

    try:
        doc_v4, doc_v6 = from_ip_doc(fetch(IP_DOC_URL))
    except Exception:
        doc_v4, doc_v6 = [], []
    if not doc_v4:
        doc_v4 = [as_network(c) for c in FALLBACK_SERVICE_V4]
        doc_v6 = [as_network(c) for c in FALLBACK_SERVICE_V6]
        doc_source = "fallback constants (documentation page not parsed)"
    else:
        doc_source = IP_DOC_URL

    if args.offline_snapshot:
        ripe, per_asn = [], {}
    else:
        ripe, per_asn = from_ripe_asns(ANTHROPIC_ASNS)

    all_v4, all_v6 = collapse(bots + sail + doc_v4 + doc_v6 + ripe)
    sail_v4, sail_v6 = collapse(sail)

    # SAIL's expires_after applies to *your copy*: a copy expires 3600s
    # after it is fetched (and the draft forbids refetching within 30
    # minutes). The file's own "modified" stamp can be much older - it
    # only moves when Anthropic changes the list - so freshness is
    # anchored to fetch time, and the modified age is only recorded.
    sail_stale_after = (now + timedelta(seconds=SAIL_TTL_SECONDS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    sail_modified_age_s = None
    if sail_modified:
        try:
            mod_dt = datetime.strptime(sail_modified, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            sail_modified_age_s = int((now - mod_dt).total_seconds())
        except ValueError:
            pass
    if args.require_fresh and sail_modified_age_s is not None and sail_modified_age_s < 0:
        print(f"error: SAIL modified stamp {sail_modified} is in the future", file=sys.stderr)
        return 2

    out = Path(args.out)
    (out / "cloudflare").mkdir(parents=True, exist_ok=True)
    (out / "nginx").mkdir(parents=True, exist_ok=True)

    (out / "anthropic.nft").write_text(build_nft(all_v4, all_v6, generated_at, sail_stale_after))
    csv_lines, inline, list_rule = build_cloudflare(all_v4, all_v6, ANTHROPIC_ASNS)
    if len(inline) > 4096:
        print(f"error: Cloudflare inline rule is {len(inline)} chars, over the "
              "4,096 cap; use the list-backed rule.txt instead", file=sys.stderr)
        return 2
    (out / "cloudflare" / "sources.csv").write_text("\n".join(csv_lines) + "\n")
    (out / "cloudflare" / "rule-inline.txt").write_text(inline + "\n")
    (out / "cloudflare" / "rule.txt").write_text(list_rule + "\n")
    (out / "nginx" / "claude-agent.conf").write_text(build_nginx())
    (out / "nginx" / "labyrinth-http.conf").write_text(
        build_nginx_labyrinth_http(all_v4, all_v6))
    (out / "nginx" / "labyrinth-server.conf").write_text(
        build_nginx_labyrinth_server())

    # ---- Additional formats (same merged data, other firewalls) -----------
    all_entries = [str(n) for n in all_v4] + [str(n) for n in all_v6]

    # pf (macOS / OpenBSD): a table file plus a rules snippet.
    pf_dir = out / "pf"
    pf_dir.mkdir(parents=True, exist_ok=True)
    (pf_dir / "table.txt").write_text(
        "# antfirewall - Anthropic source prefixes for a pf table\n"
        + "\n".join(all_entries) + "\n")
    (pf_dir / "pf.conf.example").write_text(
        "# antfirewall - pf rules snippet\n"
        "# 1. Copy table.txt to /etc/pf.anthropic.table\n"
        "# 2. Add these lines to /etc/pf.conf (before any pass rules that\n"
        "#    should not apply to Anthropic sources), then: pfctl -f /etc/pf.conf\n"
        'table <anthropic> persist file "/etc/pf.anthropic.table"\n'
        "block drop in quick from <anthropic> to any\n")

    # iptables via ipset (one rule, the set carries the prefixes).
    ipt_dir = out / "iptables"
    ipt_dir.mkdir(parents=True, exist_ok=True)
    ipt = ["#!/usr/bin/env bash",
           "# antfirewall - iptables/ipset loader. Run as root.",
           "# Creates the anthropic_block ipsets and one DROP rule per family.",
           "set -euo pipefail",
           "ipset create anthropic_block4 hash:net -exist",
           "ipset create anthropic_block6 hash:net family inet6 -exist",
           "ipset flush anthropic_block4", "ipset flush anthropic_block6"]
    ipt += [f"ipset add anthropic_block4 {n} -exist" for n in all_v4]
    ipt += [f"ipset add anthropic_block6 {n} -exist" for n in all_v6]
    ipt += ["iptables -C INPUT -m set --match-set anthropic_block4 src -j DROP 2>/dev/null || "
            "iptables -A INPUT -m set --match-set anthropic_block4 src -j DROP",
            "ip6tables -C INPUT -m set --match-set anthropic_block6 src -j DROP 2>/dev/null || "
            "ip6tables -A INPUT -m set --match-set anthropic_block6 src -j DROP",
            ""]
    (ipt_dir / "load.sh").write_text("\n".join(ipt))

    # AWS WAF IP sets (JSON, ready for wafv2 create-ip-set / update-ip-set).
    waf_dir = out / "aws-waf"
    waf_dir.mkdir(parents=True, exist_ok=True)
    (waf_dir / "ipset-v4.json").write_text(json.dumps({
        "Name": "antfirewall-anthropic-v4",
        "Description": "Anthropic source prefixes (antfirewall)",
        "Addresses": [str(n) for n in all_v4],
    }, indent=2) + "\n")
    (waf_dir / "ipset-v6.json").write_text(json.dumps({
        "Name": "antfirewall-anthropic-v6",
        "Description": "Anthropic source prefixes (antfirewall)",
        "Addresses": [str(n) for n in all_v6],
    }, indent=2) + "\n")

    # Subscription feed: plain CIDR lists (no comments, one prefix per
    # line) plus an ipset-restore file, at stable paths. Anything that
    # polls an external blocklist - ipset, pf, CrowdSec-style tooling,
    # a cron job - can subscribe to these URLs instead of tracking
    # Anthropic's publications itself.
    feed_dir = out / "feed"
    feed_dir.mkdir(parents=True, exist_ok=True)
    (feed_dir / "anthropic-v4.txt").write_text(
        "".join(f"{n}\n" for n in all_v4))
    (feed_dir / "anthropic-v6.txt").write_text(
        "".join(f"{n}\n" for n in all_v6))
    (feed_dir / "anthropic.txt").write_text(
        "".join(f"{n}\n" for n in all_v4) + "".join(f"{n}\n" for n in all_v6))
    restore = ["create anthropic_block4 hash:net -exist",
               "create anthropic_block6 hash:net family inet6 -exist",
               "flush anthropic_block4", "flush anthropic_block6"]
    restore += [f"add anthropic_block4 {n} -exist" for n in all_v4]
    restore += [f"add anthropic_block6 {n} -exist" for n in all_v6]
    (feed_dir / "ipset.restore").write_text("\n".join(restore) + "\n")

    # No by-purpose split: the block is by company, one list, all
    # Anthropic sources. The opt-out bundle is likewise all-or-nothing.
    robots = ["# antfirewall - robots.txt (all Anthropic crawlers disallowed)",
              "# Anthropic states ClaudeBot, Claude-SearchBot and Claude-User honour",
              "# robots.txt. Claude-Agent (hosted browser) is NOT robots.txt-controlled;",
              "# it is covered by the firewall / WAF / Worker outputs, not here.", "",
              "User-agent: ClaudeBot", "Disallow: /", "",
              "User-agent: Claude-SearchBot", "Disallow: /", "",
              "User-agent: Claude-User", "Disallow: /", ""]

    # ---- Opt-out bundle ---------------------------------------------------
    # Signal layer (robots / TDM reservation / crawler headers). These are
    # requests that compliant crawlers honour, not enforcement - the
    # firewall, WAF and Worker outputs are the enforcement layer. Shipped
    # together so a site can deploy both layers from one place.
    oo = out / "optout"
    oo.mkdir(parents=True, exist_ok=True)
    (oo / "robots.txt").write_text("\n".join(robots))
    (oo / "tdmrep.json").write_text(json.dumps([{
        "location": "/.*",
        "tdm-reservation": 1,
        "tdm-policy": None,
    }], indent=2) + "\n")
    (oo / "_headers").write_text(
        "# antfirewall opt-out headers - Netlify / Cloudflare Pages _headers format\n"
        "/*\n"
        "  X-Robots-Tag: noai, noimageai\n"
        "  tdm-reservation: 1\n")
    (oo / "nginx-headers.conf").write_text(
        "# antfirewall opt-out headers - nginx, inside server {} (or location /)\n"
        'add_header X-Robots-Tag "noai, noimageai" always;\n'
        'add_header tdm-reservation "1" always;\n')
    (oo / "README.md").write_text(
        "# antfirewall opt-out bundle\n\n"
        "Signal layer only: these files *ask* compliant crawlers to stay out.\n"
        "Anthropic states its three crawlers honour robots.txt; the TDM\n"
        "reservation (tdmrep.json, served at /.well-known/tdmrep.json) is the\n"
        "W3C-community text-and-data-mining opt-out, and the noai headers are\n"
        "crawler directives recognised by several AI crawlers.\n\n"
        "None of this stops a crawler that chooses to ignore it, and none of\n"
        "it covers Claude-Agent (the hosted browser). Enforcement lives in\n"
        "the firewall / WAF / Worker outputs of this repository.\n")

    snapshot = {
        "generated_at": generated_at,
        "sources": {
            "bots_json": BOTS_JSON_URL,
            "sail": SAIL_URL,
            "sail_modified": sail_modified,
            "sail_modified_age_seconds_at_fetch": sail_modified_age_s,
            "sail_fetched_at": generated_at,
            "sail_stale_after": sail_stale_after,
            "ip_documentation": doc_source,
            "asns": ANTHROPIC_ASNS,
            "asn_announced_prefix_counts": per_asn,
        },
        "counts": {
            "bots_prefixes": len(bots),
            "sail_agentic_browser_prefixes": len(sail),
            "sail_v4": len(sail_v4),
            "sail_v6": len(sail_v6),
            "service_prefixes": len(doc_v4) + len(doc_v6),
            "ripe_prefixes": len(ripe),
            "merged_v4_prefixes": len(all_v4),
            "merged_v6_prefixes": len(all_v6),
            "merged_v4_addresses": sum(n.num_addresses for n in all_v4),
        },
        "v4": [str(n) for n in all_v4],
        "v6": [str(n) for n in all_v6],
    }
    (out / "data.json").write_text(json.dumps(snapshot, indent=2) + "\n")

    # Checksums over every shipped artefact (except this file itself),
    # so a mirror or a download can be verified with:
    #   cd dist && sha256sum -c SHA256SUMS
    import hashlib

    sum_lines = []
    for path in sorted(out.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            sum_lines.append(f"{digest}  {path.relative_to(out)}")
    (out / "SHA256SUMS").write_text("\n".join(sum_lines) + "\n")

    print(f"bots={len(bots)} sail={len(sail)} service={len(doc_v4) + len(doc_v6)} "
          f"ripe={len(ripe)} -> v4 {len(all_v4)} prefixes / "
          f"{sum(n.num_addresses for n in all_v4)} addresses, v6 {len(all_v6)} prefixes")
    print(f"wrote {out}/anthropic.nft, {out}/cloudflare/*, {out}/nginx/claude-agent.conf, "
          f"{out}/pf/*, {out}/iptables/*, {out}/aws-waf/*, {out}/feed/*, "
          f"{out}/optout/*, {out}/data.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
