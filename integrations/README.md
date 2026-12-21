# antfirewall — integrations

Thin adapters that plug the subscription feed into tools people
already run. The feed is the interface; these are examples, adjust
paths and schedules to your setup.

## fail2ban

`fail2ban/action.d/antfirewall-ipset.conf` — an action that creates
the `anthropic_block4/6` ipsets, loads them from the feed and adds the
two iptables DROP rules on jail start. The ban is the set membership
itself, so `actionban` is empty by design. Refresh hourly from cron
with the `ipset.restore` feed file (see the action file's header).

## CrowdSec

`crowdsec/import.sh` — downloads the combined feed and imports every
prefix as a 2-hour ban decision via `cscli decisions import`
(CrowdSec 1.6+). Re-run hourly from cron; the firewall bouncer
enforces the decisions. Imported decisions expire unless refreshed,
which is the point: a prefix Anthropic stops announcing ages out.

## Anything else that polls a URL

pf tables, ipset, and most blocklist consumers only need the feed
URLs from the main README's "Subscription feed" section.
