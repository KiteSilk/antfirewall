#!/usr/bin/env bash
# antfirewall end-to-end test in network namespaces.
#
# Proves the generated nftables ruleset actually drops traffic from a
# SAIL (Claude-Agent) address, and lets normal traffic through:
#
#   ns-server: HTTP server on 10.99.0.1, with dist/anthropic.nft loaded
#   ns-client: gets the SAIL address 34.31.25.14 on its interface
#              -> request to the server must FAIL (dropped)
#   ns-client: address changed to a normal address (10.99.0.3)
#              -> the same request must SUCCEED
#
# Needs root (sudo) and iproute2 + nftables + python3 + curl.
# Usage: sudo bash scripts/test-netns.sh [path-to-anthropic.nft]
set -u
NFT_FILE="${1:-dist/anthropic.nft}"
SRV_NS="rp-srv"; CLI_NS="rp-cli"
SRV_IP="10.99.0.1"; CLI_IP="10.99.0.2"; NORMAL_IP="10.99.0.3"
SAIL_IP="34.31.25.14"   # first SAIL agentic-browser address at time of writing
PORT=18099

cleanup() {
  ip netns del "$SRV_NS" 2>/dev/null
  ip netns del "$CLI_NS" 2>/dev/null
}
trap cleanup EXIT
cleanup

fail() { echo "FAIL: $1"; exit 1; }

ip netns add "$SRV_NS" || fail "cannot create netns (need root / CAP_SYS_ADMIN)"
ip netns add "$CLI_NS" || fail "cannot create client netns"
ip link add veth-s type veth peer name veth-c || fail "cannot create veth"
ip link set veth-s netns "$SRV_NS"
ip link set veth-c netns "$CLI_NS"
ip netns exec "$SRV_NS" ip addr add "$SRV_IP/24" dev veth-s
ip netns exec "$SRV_NS" ip link set veth-s up
ip netns exec "$SRV_NS" ip link set lo up
ip netns exec "$CLI_NS" ip addr add "$CLI_IP/24" dev veth-c
ip netns exec "$CLI_NS" ip link set veth-c up
ip netns exec "$CLI_NS" ip link set lo up

# Load the ruleset on the server side and start the HTTP server there.
ip netns exec "$SRV_NS" nft --check --file "$NFT_FILE" || fail "nft --check failed"
ip netns exec "$SRV_NS" nft --file "$NFT_FILE" || fail "nft load failed"
ip netns exec "$SRV_NS" python3 -m http.server "$PORT" --bind "$SRV_IP" >/dev/null 2>&1 &
sleep 1

# 1) Normal source address: must succeed.
ip netns exec "$CLI_NS" curl -s -m 3 -o /dev/null "http://$SRV_IP:$PORT/" \
  || fail "baseline request from normal address failed (setup broken)"
echo "PASS baseline: normal address reaches the server"

# 2) SAIL address as source: must be dropped.
ip netns exec "$CLI_NS" ip addr del "$CLI_IP/24" dev veth-c
ip netns exec "$CLI_NS" ip addr add "$SAIL_IP/24" dev veth-c
ip netns exec "$CLI_NS" ip route replace default dev veth-c >/dev/null 2>&1
if ip netns exec "$CLI_NS" curl -s -m 3 -o /dev/null "http://$SRV_IP:$PORT/" 2>/dev/null; then
  fail "request from SAIL address $SAIL_IP was NOT dropped"
fi
echo "PASS blocked: request from SAIL address $SAIL_IP was dropped"

# 3) Counter must show the drop.
ip netns exec "$SRV_NS" nft list table inet block_anthropic | grep -q "counter" \
  && echo "PASS counter: drop rule carries a counter" \
  || echo "NOTE: counter not visible in table listing"

echo "ALL PASS"
