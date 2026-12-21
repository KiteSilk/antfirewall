#!/usr/bin/env python3
"""Offline test for lambda_function.py with a fake boto3 / wafv2 client.

Run: python3 test_lambda.py  (no AWS credentials needed)
"""

import sys
import types
import urllib.request

FEED_V4 = "34.31.25.14/32\n160.79.104.0/21\n"
FEED_V6 = "2607:6bc0::/32\n"


class FakeWAF:
    def __init__(self):
        self.sets = {}  # (name) -> dict(Id, Addresses, LockToken)
        self._seq = 0

    def list_ip_sets(self, Scope, Limit=100, NextMarker=None):
        return {"IPSets": [{"Name": n, "Id": s["Id"]} for n, s in self.sets.items()]}

    def create_ip_set(self, Name, Scope, IPAddressVersion, Addresses, Description=""):
        self._seq += 1
        set_id = f"fake-{self._seq}"
        self.sets[Name] = {"Id": set_id, "Addresses": list(Addresses), "LockToken": "t1"}
        return {"Summary": {"Id": set_id}}

    def get_ip_set(self, Name, Scope, Id):
        s = self.sets[Name]
        assert s["Id"] == Id
        return {"IPSet": {"Id": Id, "Addresses": s["Addresses"], "LockToken": s["LockToken"]}}

    def update_ip_set(self, Name, Scope, Id, Addresses, LockToken):
        s = self.sets[Name]
        assert LockToken == s["LockToken"], "stale lock token"
        s["Addresses"] = list(Addresses)
        s["LockToken"] = LockToken + "x"
        return {}


fake_waf = FakeWAF()
fake_boto3 = types.ModuleType("boto3")
fake_boto3.client = lambda service: fake_waf
fake_botocore = types.ModuleType("botocore")
fake_exceptions = types.ModuleType("botocore.exceptions")


class ClientError(Exception):
    def __init__(self, code):
        self.response = {"Error": {"Code": code}}


fake_exceptions.ClientError = ClientError
fake_botocore.exceptions = fake_exceptions
sys.modules["boto3"] = fake_boto3
sys.modules["botocore"] = fake_botocore
sys.modules["botocore.exceptions"] = fake_exceptions


class FakeResp:
    def __init__(self, text):
        self._b = text.encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_urlopen(req, timeout=0):
    url = req.full_url if hasattr(req, "full_url") else str(req)
    return FakeResp(FEED_V4 if url.endswith("anthropic-v4.txt") else FEED_V6)


urllib.request.urlopen = fake_urlopen

import lambda_function as lf  # noqa: E402

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print(f"PASS {name}")
    else:
        failed += 1
        print(f"FAIL {name}")


# 1. First run creates both sets from the feed.
out = lf.handler({}, None)
check("handler 200", out["statusCode"] == 200)
check("v4 created", fake_waf.sets["antfirewall-anthropic-v4"]["Addresses"] == ["34.31.25.14/32", "160.79.104.0/21"])
check("v6 created", fake_waf.sets["antfirewall-anthropic-v6"]["Addresses"] == ["2607:6bc0::/32"])

# 2. Second run updates in place (lock token flow).
out = lf.handler({}, None)
check("second run 200", out["statusCode"] == 200)
check("still two sets", len(fake_waf.sets) == 2)

# 3. Garbage in a feed aborts (fail-closed).
FEED_V4_BAD = "not-a-cidr\n"
orig = urllib.request.urlopen
urllib.request.urlopen = lambda req, timeout=0: FakeResp(FEED_V4_BAD if "v4" in (req.full_url if hasattr(req, "full_url") else "") else FEED_V6)
try:
    lf.handler({}, None)
    check("garbage feed raises", False)
except ValueError:
    check("garbage feed raises", True)
urllib.request.urlopen = orig

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
