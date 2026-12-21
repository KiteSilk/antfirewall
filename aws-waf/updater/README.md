# antfirewall — AWS WAF auto-updater

The IP-set JSON files in `dist/aws-waf/` are a snapshot: they go stale
like any pasted list. This SAM stack removes the manual step — an
hourly Lambda fetches the antfirewall feed and rewrites the two IP
sets (`antfirewall-anthropic-v4`, `antfirewall-anthropic-v6`) in
place.

## Deploy

```bash
cd aws-waf/updater
sam build
sam deploy --guided   # stack name: antfirewall-waf-updater
```

For CloudFront scope, deploy in `us-east-1` and set the `WafScope`
parameter to `CLOUDFRONT` (default is `REGIONAL`).

The first invocation runs on the next hour tick; to populate the sets
immediately, invoke the function once from the Lambda console or:

```bash
aws lambda invoke --function-name <function-name> /dev/stdout
```

## Attach to a Web ACL

Deployment manages the IP sets only. Add one rule to your Web ACL:

- Rule type: IP set reference statement
- IP sets: `antfirewall-anthropic-v4` and `antfirewall-anthropic-v6`
  (two statements, or one rule group referencing both)
- Action: **Block**

## Behaviour

- Schedule: `rate(1 hour)`, matching the feed's regeneration cadence
  and SAIL's one-hour expiry.
- Fail-closed: an unreachable or unparseable feed aborts the run and
  leaves the current IP sets untouched.
- Permissions: the function's role can only list / get / create /
  update WAF IP sets. It cannot change Web ACLs.
- Test (offline, fake WAF client): `python3 test_lambda.py`
