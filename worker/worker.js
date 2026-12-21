// antfirewall - Cloudflare Worker edition.
//
// Self-updating Anthropic block at the edge: the Worker fetches
// Anthropic's published source lists itself and caches them.
//
//   - SAIL (Claude-Agent): https://claude.com/.well-known/sail
//     Cache TTL 1800s (a fetched copy expires at 3600s; refetching
//     more often than every 30 minutes is not allowed).
//   - bots.json: https://claude.com/crawling/bots.json - cached 3600s.
//
// A request is blocked (403) when the ASN, the source IP (SAIL /
// bots.json / published service ranges), or the User-Agent matches
// Anthropic. Fail-open per source: a list that cannot be fetched and
// is not cached is skipped for that request. The static lists in
// dist/ fail closed instead; the two layers can be combined.

const SAIL_URL = "https://claude.com/.well-known/sail";
const BOTS_URL = "https://claude.com/crawling/bots.json";
const SAIL_TTL = 1800; // seconds; SAIL copy expires at 3600, refetch floor is 1800
const BOTS_TTL = 3600;

const ANTHROPIC_ASNS = new Set([4167, 60808, 399358, 400243, 401551]);

// Anthropic's published outbound service ranges (IP-addresses docs).
const SERVICE_V4 = ["160.79.104.0/21", "153.61.208.0/20"];
const SERVICE_V6 = ["2607:6bc0::/48"];

const UA_TOKENS = ["ClaudeBot", "Claude-SearchBot", "Claude-User", "Claude-Agent", "anthropic-ai"];

// ---------- IP helpers (pure, also used by the Node test harness) ----------

export function ipToBigInt(ip) {
  if (ip.includes(":")) {
    let [head, tail] = ip.split("::");
    let headParts = head ? head.split(":") : [];
    let tailParts = tail ? tail.split(":") : [];
    if (ip.includes(".")) {
      // IPv4-mapped tail, e.g. ::ffff:1.2.3.4 - treat last part as v4.
      const v4 = tailParts.pop();
      const n = ipToBigInt(v4);
      headParts = headParts.concat([]);
      tailParts = tailParts.concat([
        ((n >> 16n) & 0xffffn).toString(16),
        (n & 0xffffn).toString(16),
      ]);
    }
    const missing = 8 - headParts.length - tailParts.length;
    const parts = [...headParts, ...Array(Math.max(missing, 0)).fill("0"), ...tailParts];
    let out = 0n;
    for (const p of parts.slice(0, 8)) out = (out << 16n) + BigInt(parseInt(p || "0", 16));
    return { value: out, bits: 128 };
  }
  const parts = ip.split(".").map((x) => parseInt(x, 10));
  let out = 0n;
  for (const p of parts) out = (out << 8n) + BigInt(p);
  return { value: out, bits: 32 };
}

export function ipInPrefix(ip, prefix) {
  const [base, lenStr] = prefix.split("/");
  const len = lenStr === undefined ? null : parseInt(lenStr, 10);
  const a = ipToBigInt(ip);
  const b = ipToBigInt(base);
  if (a.bits !== b.bits) return false;
  const plen = len === null ? a.bits : len;
  const shift = BigInt(a.bits - plen);
  return (a.value >> shift) === (b.value >> shift);
}

export function ipInAny(ip, prefixes) {
  return prefixes.some((p) => ipInPrefix(ip, p));
}

// ---------- List parsing (pure) ----------

export function parseBotsJson(text) {
  const data = JSON.parse(text);
  const out = [];
  for (const entry of data.prefixes || []) {
    if (entry.ipv4Prefix) out.push(entry.ipv4Prefix);
    if (entry.ipv6Prefix) out.push(entry.ipv6Prefix);
  }
  return out;
}

export function parseSail(text) {
  // SAIL is TOML-flavoured but not strict TOML (doubled commas), so the
  // agentic-browser-use block is extracted textually, as in generate.py.
  const m = text.match(/name\s*=\s*"agentic-browser-use"([\s\S]*?)(?=\[\[|$)/);
  if (!m) return [];
  const tokens = m[1].match(/(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?|[0-9a-fA-F:]+::[0-9a-fA-F:]*(?:\/\d{1,3})?/g) || [];
  return tokens.filter((t) => {
    try { ipToBigInt(t.split("/")[0]); return true; } catch { return false; }
  });
}

// ---------- Decision (pure) ----------

export function decide({ ip, asn, ua }, lists) {
  if (asn !== undefined && asn !== null && ANTHROPIC_ASNS.has(Number(asn))) {
    return { block: true, reason: `asn:${asn}` };
  }
  if (ip) {
    if (lists.sail.length && ipInAny(ip, lists.sail)) return { block: true, reason: "sail:claude-agent" };
    if (lists.bots.length && ipInAny(ip, lists.bots)) return { block: true, reason: "bots:crawler-range" };
    if (ipInAny(ip, SERVICE_V4) || ipInAny(ip, SERVICE_V6)) return { block: true, reason: "service-range" };
  }
  if (ua) {
    for (const token of UA_TOKENS) {
      if (ua.includes(token)) return { block: true, reason: `ua:${token}` };
    }
  }
  return { block: false, reason: "pass" };
}

// ---------- Worker runtime ----------

async function cachedFetch(url, ttl, ctx) {
  const cache = caches.default;
  const cacheKey = new Request(url, { method: "GET" });
  let resp = await cache.match(cacheKey);
  if (resp) return resp.text();
  resp = await fetch(url, { cf: { cacheTtl: ttl, cacheEverything: true } });
  if (!resp.ok) throw new Error(`fetch ${url}: ${resp.status}`);
  const text = await resp.text();
  const toCache = new Response(text, {
    headers: { "content-type": "text/plain", "cache-control": `max-age=${ttl}` },
  });
  ctx.waitUntil(cache.put(cacheKey, toCache));
  return text;
}

async function loadLists(ctx) {
  const lists = { sail: [], bots: [] };
  try { lists.sail = parseSail(await cachedFetch(SAIL_URL, SAIL_TTL, ctx)); } catch { /* fail-open per source */ }
  try { lists.bots = parseBotsJson(await cachedFetch(BOTS_URL, BOTS_TTL, ctx)); } catch { /* fail-open per source */ }
  return lists;
}

export default {
  async fetch(request, env, ctx) {
    const ip = request.headers.get("cf-connecting-ip") || "";
    const asn = request.cf ? request.cf.asn : undefined;
    const ua = request.headers.get("user-agent") || "";
    const lists = await loadLists(ctx);
    const d = decide({ ip, asn, ua }, lists);
    if (d.block) {
      return new Response("Blocked by antfirewall (Anthropic source network).\n", {
        status: 403,
        headers: { "content-type": "text/plain", "x-antfirewall": d.reason },
      });
    }
    return fetch(request);
  },
};
