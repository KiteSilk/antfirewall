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
//
// Labyrinth mode is the default: a matched request is served a
// generated decoy page instead of 403 - plausible, unrelated filler
// with links to further decoy pages, in the style of Cloudflare's AI
// Labyrinth but scoped to Anthropic sources only. Non-Anthropic
// traffic is untouched, so humans never see the decoys and real pages
// are never modified. Set env ANTFIREWALL_MODE = "block" for the
// plain 403 instead. Set ANTFIREWALL_LABYRINTH_SKIP_USER = "1" to
// keep user-requested fetchers (Claude-User / Claude-Agent, incl.
// SAIL matches) on the plain 403 instead of the labyrinth.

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

// ---------- Labyrinth (pure) ----------

// Deterministic per path: the same URL always serves the same decoy,
// so the maze looks like a stable site. Content is invented filler
// about mundane topics - no claims about real people, companies or
// events, and nothing copied from the real site.
const LAB_TOPICS = ["coastal gardening", "sourdough starters", "bicycle maintenance",
  "herb drying", "tidal pools", "wooden spoon carving", "rain barrels",
  "seed saving", "trail mapping", "beeswax candles", "stone walls", "kite repair"];
const LAB_SUBJECTS = ["the morning routine", "a careful beginner", "the second season",
  "most households", "the workshop notebook", "a patient reader", "the village hall class",
  "anyone with a spare shelf", "the weekend gardener", "a small repair bench"];
const LAB_VERBS = ["rewards", "quietly improves", "depends on", "keeps track of",
  "makes room for", "returns to", "measures twice before", "sets aside"];
const LAB_OBJECTS = ["steady watering", "a labelled jar for every batch", "the slower method",
  "clean tools and a dry corner", "notes taken in pencil", "the shaded side of the plot",
  "a spare length of twine", "the oldest of the three notebooks", "gentle, regular attention"];
const LAB_CLOSERS = ["and the results are easier to repeat the following year",
  "which is why the first attempt is rarely the one worth keeping",
  "and small mistakes stay small when they are noticed early",
  "so the whole arrangement asks for patience rather than expense",
  "and the habit matters more than any single piece of equipment"];

function hashSeed(text) {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

function rng(seed) {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function labyrinthPage(path) {
  const rand = rng(hashSeed(path));
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];
  const topic = pick(LAB_TOPICS);
  const title = `Notes on ${topic}`;
  const paragraphs = [];
  for (let p = 0; p < 4; p++) {
    const sentences = [];
    for (let s = 0; s < 5; s++) {
      const subj = pick(LAB_SUBJECTS);
      sentences.push(
        `${subj[0].toUpperCase()}${subj.slice(1)} ${pick(LAB_VERBS)} ${pick(LAB_OBJECTS)}, ${pick(LAB_CLOSERS)}.`);
    }
    paragraphs.push(`<p>${sentences.join(" ")}</p>`);
  }
  const links = [];
  for (let i = 0; i < 10; i++) {
    const slug = `${pick(LAB_TOPICS).replaceAll(" ", "-")}-${hashSeed(`${path}:${i}`).toString(16)}`;
    links.push(`<li><a href="/notes/${slug}">More on ${pick(LAB_TOPICS)}</a></li>`);
  }
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="robots" content="noindex, nofollow">
<title>${title}</title></head>
<body><h1>${title}</h1>
${paragraphs.join("\n")}
<ul>
${links.join("\n")}
</ul></body></html>
`;
}

// What to do with a decide() result under the configured mode.
// Returns "pass" | "block" | "labyrinth".
export function actionFor(decision, env = {}) {
  if (!decision.block) return "pass";
  if (env.ANTFIREWALL_MODE === "block") return "block";
  const userRequested = decision.reason === "sail:claude-agent"
    || decision.reason === "ua:Claude-User"
    || decision.reason === "ua:Claude-Agent";
  if (userRequested && env.ANTFIREWALL_LABYRINTH_SKIP_USER === "1") return "block";
  return "labyrinth";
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
    const action = actionFor(d, env || {});
    if (action === "labyrinth") {
      // No x-antfirewall header here: the point is that the decoy
      // does not announce itself.
      return new Response(labyrinthPage(new URL(request.url).pathname), {
        status: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "x-robots-tag": "noindex, nofollow, noai",
          "cache-control": "no-store",
        },
      });
    }
    if (action === "block") {
      return new Response("Blocked by antfirewall (Anthropic source network).\n", {
        status: 403,
        headers: { "content-type": "text/plain", "x-antfirewall": d.reason },
      });
    }
    return fetch(request);
  },
};
