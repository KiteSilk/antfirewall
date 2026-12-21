# antfirewall opt-out bundle

Signal layer only: these files *ask* compliant crawlers to stay out.
Anthropic states its three crawlers honour robots.txt; the TDM
reservation (tdmrep.json, served at /.well-known/tdmrep.json) is the
W3C-community text-and-data-mining opt-out, and the noai headers are
crawler directives recognised by several AI crawlers.

None of this stops a crawler that chooses to ignore it, and none of
it covers Claude-Agent (the hosted browser). Enforcement lives in
the firewall / WAF / Worker outputs of this repository.
