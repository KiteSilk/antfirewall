"""antfirewall - AWS WAF IP-set auto-updater.

Runs hourly (EventBridge schedule, see template.yaml). Fetches the
antfirewall subscription feed (plain CIDR lists regenerated hourly in
the antfirewall repository) and replaces the addresses of the two WAF
IP sets with the current feed contents, so a WAF deployment stays
current without anyone re-pasting rules.

Fail-closed: a feed that cannot be fetched, or that parses to zero
valid prefixes, aborts the run and leaves the IP sets untouched.

Standard library plus boto3 (provided by the Lambda runtime).
"""

from __future__ import annotations

import ipaddress
import os
import urllib.request

import boto3
from botocore.exceptions import ClientError

FEED_V4_URL = os.environ.get(
    "FEED_V4_URL",
    "https://raw.githubusercontent.com/KiteSilk/antfirewall/main/dist/feed/anthropic-v4.txt",
)
FEED_V6_URL = os.environ.get(
    "FEED_V6_URL",
    "https://raw.githubusercontent.com/KiteSilk/antfirewall/main/dist/feed/anthropic-v6.txt",
)
IPSET_NAME_V4 = os.environ.get("IPSET_NAME_V4", "antfirewall-anthropic-v4")
IPSET_NAME_V6 = os.environ.get("IPSET_NAME_V6", "antfirewall-anthropic-v6")
SCOPE = os.environ.get("WAF_SCOPE", "REGIONAL")  # or CLOUDFRONT (deploy in us-east-1)


def fetch_feed(url: str, version: int) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": "antfirewall-waf-updater/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - fixed feed URL
        text = resp.read().decode("utf-8", "replace")
    addrs = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        net = ipaddress.ip_network(line, strict=False)  # raises on garbage
        if net.version != version:
            raise ValueError(f"feed {url}: {line} is not IPv{version}")
        addrs.append(str(net))
    if not addrs:
        raise ValueError(f"feed {url}: no prefixes parsed")
    return addrs


def find_ipset_id(client, name: str, scope: str) -> str | None:
    marker = None
    while True:
        kwargs = {"Scope": scope, "Limit": 100}
        if marker:
            kwargs["NextMarker"] = marker
        resp = client.list_ip_sets(**kwargs)
        for summary in resp.get("IPSets", []):
            if summary["Name"] == name:
                return summary["Id"]
        marker = resp.get("NextMarker")
        if not marker:
            return None


def sync_ipset(client, name: str, version: int, scope: str, addresses: list[str]) -> str:
    ip_version = "IPV4" if version == 4 else "IPV6"
    set_id = find_ipset_id(client, name, scope)
    if set_id is None:
        resp = client.create_ip_set(
            Name=name,
            Scope=scope,
            IPAddressVersion=ip_version,
            Addresses=addresses,
            Description="Anthropic source prefixes (antfirewall feed)",
        )
        return f"created {name} with {len(addresses)} addresses ({resp['Summary']['Id']})"
    for attempt in range(2):
        current = client.get_ip_set(Name=name, Scope=scope, Id=set_id)["IPSet"]
        try:
            client.update_ip_set(
                Name=name,
                Scope=scope,
                Id=set_id,
                Addresses=addresses,
                LockToken=current["LockToken"],
            )
            return f"updated {name}: {len(addresses)} addresses"
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "WAFOptimisticLockException" and attempt == 0:
                continue
            raise
    raise RuntimeError("unreachable")


def handler(event, context):  # noqa: ARG001 - Lambda signature
    client = boto3.client("wafv2")
    results = []
    for name, url, version in (
        (IPSET_NAME_V4, FEED_V4_URL, 4),
        (IPSET_NAME_V6, FEED_V6_URL, 6),
    ):
        addresses = fetch_feed(url, version)
        results.append(sync_ipset(client, name, version, SCOPE, addresses))
    for line in results:
        print(line)
    return {"statusCode": 200, "body": "; ".join(results)}
