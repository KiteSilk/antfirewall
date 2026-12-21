// Node test harness for worker.js pure functions (no Workers runtime).
// Run: node worker/test.mjs
import { decide, parseSail, parseBotsJson, ipInPrefix, labyrinthPage, actionFor } from "./worker.js";

let failures = 0;
function check(name, got, want) {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (!ok) failures++;
  console.log(`${ok ? "PASS" : "FAIL"} ${name}: got=${JSON.stringify(got)} want=${JSON.stringify(want)}`);
}

// IP matching
check("v4 in /21", ipInPrefix("160.79.104.10", "160.79.104.0/21"), true);
check("v4 outside /21", ipInPrefix("160.79.112.10", "160.79.104.0/21"), false);
check("v4 single", ipInPrefix("34.31.25.14", "34.31.25.14"), true);
check("v6 in /48", ipInPrefix("2607:6bc0::10", "2607:6bc0::/48"), true);
check("v6 outside", ipInPrefix("2607:6bc1::10", "2607:6bc0::/48"), false);

// Parsers against samples shaped like the real files
const sailSample = `schema = "draft-kelley-webbotauth-sail-00"
modified = 2026-12-20T05:15:13Z
expires_after = 3600
[[prefix_sets]]
name = "agentic-browser-use"
exclusive = true, ipv4_prefixes = [, "34.31.25.14",, "153.61.208.16",, ], ipv6_prefixes = [, ]
[[prefix_sets]]
name = "crawling"
exclusive = false, ipv4_prefixes = [, "216.73.216.0/22",, ], ipv6_prefixes = [, ]`;
check("sail parse", parseSail(sailSample), ["34.31.25.14", "153.61.208.16"]);

const botsSample = JSON.stringify({ prefixes: [
  { ipv4Prefix: "216.73.216.0/22" }, { ipv4Prefix: "34.162.230.222" },
] });
check("bots parse", parseBotsJson(botsSample), ["216.73.216.0/22", "34.162.230.222"]);

const lists = { sail: parseSail(sailSample), bots: parseBotsJson(botsSample) };

// Decisions
check("sail ip blocked", decide({ ip: "34.31.25.14", asn: 15169, ua: "Mozilla" }, lists).block, true);
check("bots ip blocked", decide({ ip: "216.73.216.9", asn: 15169, ua: "Mozilla" }, lists).block, true);
check("service ip blocked", decide({ ip: "153.61.210.1", asn: 15169, ua: "Mozilla" }, lists).block, true);
check("anthropic asn blocked", decide({ ip: "8.8.8.8", asn: 399358, ua: "Mozilla" }, lists).block, true);
check("claude-agent ua blocked", decide({ ip: "8.8.8.8", asn: 15169, ua: "Mozilla (compatible; Claude-Agent/1.0)" }, lists).block, true);
check("claudebot ua blocked", decide({ ip: "8.8.8.8", asn: 15169, ua: "ClaudeBot/1.0" }, lists).block, true);
check("normal passes", decide({ ip: "8.8.8.8", asn: 15169, ua: "Mozilla/5.0" }, lists), { block: false, reason: "pass" });

// Labyrinth mode
const page = labyrinthPage("/some/real/page");
check("labyrinth deterministic", labyrinthPage("/some/real/page") === page, true);
check("labyrinth varies by path", labyrinthPage("/other/page") === page, false);
check("labyrinth link count", (page.match(/<a href="\/notes\//g) || []).length, 10);
check("labyrinth noindex", page.includes('content="noindex, nofollow"'), true);
check("labyrinth does not name itself", /antfirewall|anthropic|claude/i.test(page), false);

const sailHit = decide({ ip: "34.31.25.14", asn: 15169, ua: "Mozilla" }, lists);
const botsHit = decide({ ip: "216.73.216.9", asn: 15169, ua: "Mozilla" }, lists);
const passHit = decide({ ip: "8.8.8.8", asn: 15169, ua: "Mozilla/5.0" }, lists);
check("default mode is labyrinth", actionFor(botsHit, {}), "labyrinth");
check("block mode blocks", actionFor(botsHit, { ANTFIREWALL_MODE: "block" }), "block");
check("labyrinth mode decoys crawler", actionFor(botsHit, { ANTFIREWALL_MODE: "labyrinth" }), "labyrinth");
check("labyrinth mode decoys agent by default", actionFor(sailHit, { ANTFIREWALL_MODE: "labyrinth" }), "labyrinth");
check("skip-user keeps agent on 403",
  actionFor(sailHit, { ANTFIREWALL_MODE: "labyrinth", ANTFIREWALL_LABYRINTH_SKIP_USER: "1" }), "block");
check("skip-user still decoys crawler",
  actionFor(botsHit, { ANTFIREWALL_MODE: "labyrinth", ANTFIREWALL_LABYRINTH_SKIP_USER: "1" }), "labyrinth");
check("labyrinth never touches pass", actionFor(passHit, { ANTFIREWALL_MODE: "labyrinth" }), "pass");

console.log(failures === 0 ? "ALL PASS" : `${failures} FAILURES`);
process.exit(failures === 0 ? 0 : 1);
