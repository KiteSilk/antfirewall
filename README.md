# antfirewall

[![regenerate-blocklist](https://github.com/KiteSilk/antfirewall/actions/workflows/generate.yml/badge.svg)](https://github.com/KiteSilk/antfirewall/actions/workflows/generate.yml)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

A generator for blocklists that cut off Anthropic's source networks.
Written from scratch, taking LEXUGE/robotic as a reference; no code or data is copied from it.

## What it fixes over the original

1. **SAIL coverage** — ingests the `agentic-browser-use` set from `claude.com/.well-known/sail`, blocking the hosted browser (Claude-Agent) source IPs the original missed entirely.
2. **nftables self-breakage fixed** — the original ruleset dropped reply packets from Anthropic too, breaking the host's own Claude API calls. This ruleset starts the chain with `ct state established,related accept`.
3. **User-Agent rules included** — Cloudflare / nginx rules matching the `Claude-Agent` token are generated alongside the IP lists.
4. **SAIL freshness** — a fetched SAIL copy expires 3600 seconds after fetching, and refetching is limited to once every 30 minutes. `data.json` records fetch and expiry times; hourly regeneration is the intended mode of operation.
5. **Fail-closed generation** — if a source cannot be fetched or comes back empty, generation aborts and the previous list stays in place. A partial list is never emitted as a success.

## Sources (all public)

| Source | Contents |
|---|---|
| `claude.com/crawling/bots.json` | Prefixes for ClaudeBot / Claude-SearchBot / Claude-User |
| `claude.com/.well-known/sail` | Claude-Agent (hosted browser) source IPs |
| Claude Platform IP-addresses documentation | Outbound service ranges |
| ARIN-registered ASNs + RIPEstat | Anthropic's 5 ASNs and their announced prefixes |

## Policy

The block is not split by purpose. It is by company: all Anthropic source traffic is blocked.

## Quickstart

**Linux server (nftables)** — no clone needed; the bootstrap clones to `/opt/antfirewall` and runs the installer (regenerates, validates, backs up the current table, applies, rolls back on failure). Add `--with-updater` for the hourly systemd timer:

```bash
curl -fsSL https://raw.githubusercontent.com/KiteSilk/antfirewall/main/scripts/bootstrap.sh | sudo bash -s -- --with-updater
```

From a checkout, `sudo bash install.sh` does the same without the bootstrap.

**Cloudflare** — either deploy the self-updating Worker:

```bash
cd worker && npx wrangler deploy
```

or create an IP list from `dist/cloudflare/sources.csv` and add the rule in `dist/cloudflare/rule.txt` as a WAF custom rule.

**Other firewalls** — ready-made outputs are in `dist/pf/` (table + rules snippet), `dist/iptables/load.sh` (ipset), and `dist/aws-waf/` (WAF IP sets, JSON).

## Usage

```bash
python3 generate.py            # writes dist/ (standard library only, Python 3.10+)
python3 generate.py --out /path/to/out
```

Example output:

```
bots=15 sail=66 service=2 ripe=4 -> v4 82 prefixes / 7502 addresses, v6 2 prefixes
wrote dist/anthropic.nft, dist/cloudflare/*, dist/nginx/claude-agent.conf, dist/pf/*, dist/iptables/*, dist/aws-waf/*, dist/optout/*, dist/data.json
```

Validate the nftables ruleset before loading it:

```bash
sudo nft --check --file dist/anthropic.nft
sudo nft --file dist/anthropic.nft
```

Outputs:

- `dist/anthropic.nft` — nftables ruleset (`table inet block_anthropic`, counters on the drop rules)
- `dist/cloudflare/sources.csv` — entries for a Cloudflare IP list (register as `$anthropic_block`)
- `dist/cloudflare/rule.txt` — WAF rule referencing the list (ASN + list + UA)
- `dist/cloudflare/rule-inline.txt` — standalone WAF rule (ASN + all prefixes + UA, within the 4,096-character limit)
- `dist/nginx/claude-agent.conf` — Claude-Agent User-Agent block
- `dist/nginx/labyrinth-http.conf` / `labyrinth-server.conf` — labyrinth mode (below)
- `dist/pf/*` — pf table file and rules snippet (macOS / OpenBSD)
- `dist/iptables/load.sh` — iptables loader using ipset
- `dist/aws-waf/*.json` — AWS WAF IP sets (v4 / v6)
- `dist/optout/*` — opt-out bundle (below)
- `dist/data.json` — generation snapshot (sources, timestamps, counts)
- `install.sh` — one-command nftables install (validate, back up, apply, roll back on failure)

## Subscription feed

Plain CIDR lists at stable URLs, regenerated hourly with the rest of `dist/`. Anything that polls an external blocklist can subscribe instead of tracking Anthropic's publications itself:

```
https://raw.githubusercontent.com/KiteSilk/antfirewall/main/dist/feed/anthropic-v4.txt
https://raw.githubusercontent.com/KiteSilk/antfirewall/main/dist/feed/anthropic-v6.txt
https://raw.githubusercontent.com/KiteSilk/antfirewall/main/dist/feed/ipset.restore
```

Example — hourly ipset refresh from cron:

```bash
curl -fsSL https://raw.githubusercontent.com/KiteSilk/antfirewall/main/dist/feed/ipset.restore | sudo ipset restore -exist
```

## AWS WAF auto-update

The IP-set JSON in `dist/aws-waf/` is a snapshot. `aws-waf/updater/` is a SAM stack whose hourly Lambda rewrites the two IP sets from the feed, so a WAF deployment stays current without re-pasting: `sam build && sam deploy`. See its README.

## Cloudflare Worker edition

`worker/worker.js` is a self-updating edition that runs at the edge. The Worker fetches and caches SAIL and bots.json itself (SAIL: 30 minutes) and answers when the ASN, source IP, or User-Agent matches Anthropic — with the labyrinth by default, or a 403 in block mode. It is fail-open per source: a list that cannot be fetched and is not cached is skipped for that request. Logic tests: `node worker/test.mjs`.

## Labyrinth mode

Instead of 403, Anthropic sources can be served generated decoy pages — plausible, unrelated filler with links to further decoys, in the style of Cloudflare's AI Labyrinth but scoped to Anthropic only. Non-Anthropic traffic is untouched and real pages are never modified; decoys carry `noindex` and name neither Anthropic nor this project. The content is invented filler about mundane topics, with no claims about real people, companies or events.

- **Worker:** labyrinth is the default (`ANTFIREWALL_MODE = "labyrinth"` in `worker/wrangler.toml`); set it to `"block"` for the plain 403. Decoys are generated per path, so the maze is unbounded and stable per URL.
- **nginx:** include `dist/nginx/labyrinth-http.conf` in `http {}` and `dist/nginx/labyrinth-server.conf` in `server {}`, after generating the static decoy set with `sudo python3 scripts/make-labyrinth.py` (512 interlinked pages by default). Without the labyrinth includes, nginx keeps the plain 403 behaviour.

By default every Anthropic match gets the labyrinth, including user-requested fetchers (Claude-User / Claude-Agent). To keep those on a plain 403, set `ANTFIREWALL_LABYRINTH_SKIP_USER = "1"` on the Worker, or follow the note in `labyrinth-server.conf` for nginx.

## Host updater

`updater/antfirewall_update.py` performs the hourly update on an nftables host (systemd `.service` / `.timer` included): regenerate, `nft --check`, back up the loaded table, apply, verify — and roll back to the backup on failure. The newest 24 backups are kept.

The units expect the checkout at `/opt/antfirewall`:

```bash
sudo git clone <this-repo> /opt/antfirewall
sudo cp /opt/antfirewall/updater/antfirewall-update.{service,timer} /etc/systemd/system/
sudo systemctl enable --now antfirewall-update.timer
```

## Counters and end-to-end test

Drop counts are read with `sudo python3 scripts/show-counts.py`.
`scripts/test-netns.sh` is an end-to-end test that sends real requests from a SAIL address inside network namespaces and verifies they are dropped; it also runs as the manual `netns-test` job in GitHub Actions.

## Opt-out bundle

`dist/optout/` contains a robots.txt (all crawlers disallowed), a TDM reservation file (tdmrep.json), and noai header sets (_headers / nginx). These are signals to compliant crawlers, not enforcement. Claude-Agent is not governed by robots.txt; enforcement is the firewall / WAF / Worker layer.

## Measured (generated 2026-12-21)

- bots: 15 prefixes / SAIL: 66 IPs / service: 2 ranges / RIPE: 4 prefixes
- Merged: 82 IPv4 prefixes, 7,502 addresses; 2 IPv6 prefixes
- The difference from the original's 7,437 addresses is essentially the 66 SAIL entries (one overlaps a service range)

## Limits

IP-based blocking can only cover addresses Anthropic publishes. Traffic via proxies, third-party copies such as Common Crawl, and Claude in Chrome running in the user's own browser are out of scope.

## License

MITNC-1.0 (MIT + NO CLAUDE, `LicenseRef-MITNC-1.0`). See the bundled `LICENSE` (copyright: KiteSilk). A source-available license that grants MIT-style rights to everyone except Anthropic, PBC — its affiliates, crawlers, training/evaluation pipelines, products, and internal research models receive no rights. It does not meet the OSI Open Source Definition.
