#!/usr/bin/env bash
# antfirewall - import the feed into CrowdSec as ban decisions.
#
# Requires cscli with `decisions import` (CrowdSec 1.6+). Decisions
# imported this way carry a duration; re-run hourly from cron to keep
# them alive, e.g.:
#
#   17 * * * * root /opt/antfirewall/integrations/crowdsec/import.sh
#
# The firewall bouncer then enforces the decisions like any other
# CrowdSec ban. To remove: cscli decisions delete --type ban -i <ip>
# (or let them expire).
set -euo pipefail

FEED_URL="https://raw.githubusercontent.com/KiteSilk/antfirewall/main/dist/feed/anthropic.txt"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

curl -fsSL "$FEED_URL" -o "$TMP"
# One value per line is the "values" import format.
cscli decisions import -i "$TMP" --format values --type ban --duration 2h --reason antfirewall
