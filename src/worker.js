// Mount Temple Golf Club app: results server (Cloudflare Worker)
//
// Fetches data from the Master Scoreboard API for the club app, following
// HandicapMaster's "Master Scoreboard Application Programming Interface" v14.
// Every licence rule from that guide is enforced here, so the app cannot
// break them by accident. See RULES below and README.md.
//
// Settings (Cloudflare dashboard -> Worker -> Settings -> Variables):
//   MSB_CWID         Club Web ID, 4277 for Mount Temple
//   MSB_SECRET_KEY   Secret Key supplied by HandicapMaster (add as an encrypted SECRET, never in code)
//   ALLOWED_ORIGIN   The app's web address: https://mounttemplegolf.app
//   APP_HOST         The app's host name; other addresses (workers.dev, www.) redirect to it.
//   APP_ACCESS_CODE  Optional. If set, the app must send this code (header X-App-Code)
//                    so only members with the club code can load results.

import { TEAMS } from "./teams.js";
import { pushRoutes, notify, interclubMessage, getState, setState } from "./push.js";

export const USER_AGENT = "Mount Temple Golf Club App";
// Master Scoreboard "Series & Eclectics" names used for the Winter League (override with settings WL_FRONT / WL_BACK).
export const WL_FRONT = "Winter League Front 9 2026";
export const WL_BACK = "Winter League Back 9 2026";
const BASE = "https://www.masterscoreboard.co.uk/api/public/v1/";

// RULES (from the API guide)
// 1. Auth (section 3): a JWT, HS256, with aud "msb-api", iss = Club Web ID and iat = now,
//    signed with the Secret Key and sent as "Authorization: Bearer <token>".
//    HandicapMaster (Shaun O'Donnell, 22 Dec 2026): "the token should be regenerated at least
//    every 30 seconds to avoid timeouts". getToken() never uses a token older than
//    TOKEN_MAX_AGE (20 seconds, a safe margin), and a call that is refused gets one retry
//    with a brand-new token.
// 2. Every request carries a User-Agent header naming the app/club (section 3, change log v9 and v12).
// 3. WHS Handicap Indexes may not be shown on ANY screen unless the player is logged in with
//    their own login and password (section 1). The app has no member login, so every
//    "handicap" field is removed before data reaches the app.
// 4. APIs marked "restricted licencing" (handicap list, handicap record) and the per-member
//    APIs are not served at all until a member login exists (see LOGIN_ONLY).
// 5. "licenceRestrictions" text is "not for publication" (sections 5 and 7), so it is removed.
// 6. When member logins are added later, a plus index must show as "+2.1" (never "-2.1"), and
//    any "mandatoryNotice" must show above a handicap list or below a handicap record.
//    displayHandicap() below keeps the API's display format.
// Privacy (not an API rule): nationalId (the Golf Ireland member number) is removed too.

// Endpoints the app may call, with the parameters each accepts.
export const ALLOWED = {
  competitions_closed_list: ["Count", "Offset", "Gender", "Date"],
  competition_closed_result: ["Comp_ID", "ReportID"],
  competition_closed_scores: ["Comp_ID"],
  competitions_leaderboard_list: [],
  competition_leaderboard: ["Comp_ID", "Division", "Gross"],
  fixture_list: [],
  competition_start_sheet: ["Comp_ID"],
  competitions_bestof_list: [],
  competition_bestof_result: ["Series_ID"],
  competitions_matchplay_list: [],
  competition_matchplay_draw: ["Comp_ID"],
  ordersofmerit_list: [],
  orderofmerit: ["Series_ID"],
  eclectics_list: [],
  eclectic_result: ["Eclectic_ID"],
  eclectic_analysis: ["Eclectic_ID"],
  good_scoring_reports_list: [],
  good_scoring_report: ["Report_ID"],
};

// Restricted or per-member endpoints: refused until the app has member logins.
export const LOGIN_ONLY = ["handicap_list", "player_hcap_record", "player_play_record", "player_scores"];

// How long each answer is reused before asking Master Scoreboard again (seconds).
// Live leader boards refresh quickly; closed results and fixtures change only when the club publishes.
const FRESH = { winter_league: 300, series: 300, competitions_leaderboard_list: 120, competition_leaderboard: 120, fixture_list: 3600, default: 900 };

// Keys removed from every response before it reaches the app.
const STRIP = new Set(["handicap", "nationalId", "licenceRestrictions"]);

export function sanitize(value) {
  if (Array.isArray(value)) return value.map(sanitize);
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) if (!STRIP.has(k)) out[k] = sanitize(v);
    return out;
  }
  return value;
}

// For later, when member logins exist: keep the WHS display format ("+2.1" for plus indexes).
export function displayHandicap(h) {
  if (h === undefined || h === null || h === "") return "";
  const s = String(h).trim();
  if (s === "-" || s === "Away") return s;
  if (s.startsWith("-")) return "+" + s.slice(1); // defensive: never show a plus index with a minus sign
  return s;
}

const b64url = (bytes) => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const enc = new TextEncoder();

export async function makeToken(cwid, secret, now = Math.floor(Date.now() / 1000)) {
  const header = b64url(enc.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const payload = b64url(enc.encode(JSON.stringify({ aud: "msb-api", iss: String(cwid), iat: now })));
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(`${header}.${payload}`)));
  return `${header}.${payload}.${b64url(sig)}`;
}

export function buildUrl(endpoint, cwid, params) {
  const allowed = ALLOWED[endpoint];
  if (!allowed) return null;
  const u = new URL(`${BASE}${endpoint}.php`);
  u.searchParams.set("CWID", String(cwid));
  for (const name of allowed) {
    const v = params.get(name);
    if (v !== null && v !== "") {
      if (name === "Date" ? !/^\d{4}-\d{2}-\d{2}$/.test(v) : name === "Gender" ? !/^(M|Male|F|Female|B|Both)$/.test(v) : name === "Gross" ? !/^(True|False)$/.test(v) : !/^\d{1,9}$/.test(v)) {
        throw new Error(`Bad value for ${name}`);
      }
      u.searchParams.set(name, v);
    }
  }
  return u;
}

// Token reuse: at most TOKEN_MAX_AGE seconds old, well inside HandicapMaster's 30-second limit.
export const TOKEN_MAX_AGE = 20;
let tokenCache = null; // { token, iat, cwid }
export async function getToken(cwid, secret, { now = Math.floor(Date.now() / 1000), force = false } = {}) {
  if (!force && tokenCache && tokenCache.cwid === String(cwid) && now - tokenCache.iat < TOKEN_MAX_AGE && now >= tokenCache.iat) {
    return tokenCache.token;
  }
  const token = await makeToken(cwid, secret, now);
  tokenCache = { token, iat: now, cwid: String(cwid) };
  return token;
}
export function resetTokenCache() { tokenCache = null; }

export async function callMsb(endpoint, params, env, fetchImpl = fetch) {
  const url = buildUrl(endpoint, env.MSB_CWID, params);
  const send = async (force) => fetchImpl(url.toString(), {
    headers: {
      Authorization: `Bearer ${await getToken(env.MSB_CWID, env.MSB_SECRET_KEY, { force })}`,
      "User-Agent": USER_AGENT,
      Accept: "application/json",
    },
  });
  let res = await send(false);
  // Token refused or timed out: try once more with a freshly generated token.
  if (res.status === 401 || res.status === 403) res = await send(true);
  if (!res.ok) throw new Error(`Master Scoreboard answered ${res.status}`);
  return sanitize(await res.json());
}


// Names arrive as "Surname, First" and may contain HTML entities such as &quot;.
export function decodeEntities(t) {
  return String(t ?? "").replace(/&(#\d+|#x[0-9a-f]+|quot|amp|apos|lt|gt|#39);/gi, (m, e) => {
    const k = e.toLowerCase();
    if (k[0] === "#") return String.fromCodePoint(k[1] === "x" ? parseInt(k.slice(2), 16) : parseInt(k.slice(1), 10));
    return { quot: '"', amp: "&", apos: "'", lt: "<", gt: ">" }[k] ?? m;
  });
}
export function displayName(n) {
  const t = decodeEntities(n).trim();
  const i = t.indexOf(",");
  return (i > 0 ? `${t.slice(i + 1).trim()} ${t.slice(0, i).trim()}` : t).replace(/\s+/g, " ");
}

// Winter League: built from the two Master Scoreboard best-of series (best 4 front-nine and best 4 back-nine
// scores for each player), plus the club's teams of three from teams.js.
export async function winterLeague(env, fetchImpl = fetch, teams = TEAMS) {
  const frontName = env.WL_FRONT || WL_FRONT, backName = env.WL_BACK || WL_BACK;
  const list = await callMsb("competitions_bestof_list", new URLSearchParams(), env, fetchImpl);
  const find = (name) => (list.series || []).find((x) => decodeEntities(x.name).trim().toLowerCase() === name.toLowerCase());
  const fs = find(frontName), bs = find(backName);
  if (!fs || !bs) throw new Error(`Series not found: ${!fs ? frontName : ""} ${!bs ? backName : ""}`.trim());
  const [front, back] = await Promise.all([fs, bs].map((x) => callMsb("competition_bestof_result", new URLSearchParams({ Series_ID: String(x.seriesId) }), env, fetchImpl)));
  const players = new Map();
  for (const [res, side] of [[front, "front"], [back, "back"]]) {
    for (const sec of res.sections || []) for (const p of sec.players || []) {
      const id = p.player?.playerId;
      if (id == null) continue;
      const e = players.get(id) || { id, name: displayName(p.player.name), front: [], back: [] };
      e[side] = (p.bestScores || []).map((pts) => ({ p: Number(pts), d: "" }));
      players.set(id, e);
    }
  }
  const used = new Set();
  const outTeams = teams.map((t) => ({
    name: t.name,
    players: t.players.map((tp) => {
      const e = tp.id != null && players.get(tp.id);
      if (e) { used.add(tp.id); return e; }
      return { id: tp.id ?? null, name: tp.name, front: [], back: [] };
    }),
  }));
  const free = [...players.values()].filter((p) => !used.has(p.id));
  const asAt = ((front.details || []).find((d) => /as at /i.test(d)) || "").replace(/^.*as at /i, "");
  return { meta: { front: frontName, back: backName, asAt, declareDate: list.declareDate || "" }, teams: outTeams, free };
}

// ---------------------------------------------------------------------------
// Interclub matches (live match scoring). Stored in Cloudflare D1 (binding DB).
// Anyone can read; only a captain with CAPTAIN_CODE (a Cloudflare secret) can create, score or delete.
// Opposition player names are never stored: only our players and the opposing club's name.
// A match is one day: each game is played either at home or away, at the same time, all counting to one score.
// ---------------------------------------------------------------------------
const FORMATS = new Set(["singles", "fourball", "foursomes"]);
const LEG_STATUS = new Set(["upcoming", "live", "finished"]);
const RESULTS = new Set(["won", "halved", "lost"]);
const str = (v, max) => String(v ?? "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, max);

export function validateTie(t, id) {
  if (!t || typeof t !== "object") throw new Error("Match details missing.");
  const opponent = str(t.opponent, 60);
  if (!opponent) throw new Error("Opposing club is required.");
  const legsIn = Array.isArray(t.legs) ? t.legs.slice(0, 2) : [];
  if (!legsIn.length) throw new Error("A match needs at least one leg.");
  const legs = legsIn.map((l, i) => {
    const gamesIn = Array.isArray(l.games) ? l.games.slice(0, 12) : [];
    const games = gamesIn.map((g, j) => {
      const format = FORMATS.has(g.format) ? g.format : "singles";
      const nPlayers = format === "singles" ? 1 : 2;
      const players = (Array.isArray(g.players) ? g.players : []).slice(0, nPlayers).map((p) => str(p, 40));
      while (players.length < nPlayers) players.push("");
      const history = (Array.isArray(g.history) ? g.history : []).filter((h) => h === "W" || h === "H" || h === "L").slice(0, 18);
      return { id: str(g.id, 20) || `g${j + 1}`, venue: g.venue === "away" ? "away" : "home", format, players, history, result: RESULTS.has(g.result) ? g.result : null };
    });
    const date = /^\d{4}-\d{2}-\d{2}$/.test(l.date || "") ? l.date : "";
    return { leg: i + 1, venue: l.venue === "away" ? "away" : "home", date, status: LEG_STATUS.has(l.status) ? l.status : "upcoming", games };
  });
  return { id, opponent, competition: str(t.competition, 60), legs, createdAt: Number(t.createdAt) || Date.now(), updatedAt: Date.now() };
}

function sameCode(a, b) {
  a = String(a || ""); b = String(b || "");
  if (!a || !b || a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

export async function interclub(request, env, url, ctx = null) {
  if (!env.DB) return json(env, 503, { error: "Match database not connected." });
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS ties (id TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL)").run();
  const rest = url.pathname.replace(/^\/api\/interclub\/?/, "");
  if (request.method === "GET" && rest === "") {
    const { results } = await env.DB.prepare("SELECT data FROM ties ORDER BY updated DESC LIMIT 60").all();
    return new Response(JSON.stringify({ ties: results.map((r) => JSON.parse(r.data)), at: Date.now() }), { headers: cors(env, { "Cache-Control": "no-store" }) });
  }
  if (!env.CAPTAIN_CODE) return json(env, 503, { error: "Admin access not set up yet." });
  if (!sameCode(request.headers.get("X-Captain-Code"), env.CAPTAIN_CODE)) return json(env, 401, { error: "Admin code not recognised." });
  if (request.method === "POST" && rest === "auth") return json(env, 200, { ok: true });
  if (!/^[a-z0-9-]{6,40}$/.test(rest)) return json(env, 404, { error: "Unknown match." });
  if (request.method === "PUT") {
    let tie;
    try { tie = validateTie(await request.json(), rest); } catch (e) { return json(env, 400, { error: e.message }); }
    const prev = await env.DB.prepare("SELECT data FROM ties WHERE id = ?1").bind(rest).first();
    await env.DB.prepare("INSERT INTO ties (id, data, updated) VALUES (?1, ?2, ?3) ON CONFLICT(id) DO UPDATE SET data = ?2, updated = ?3").bind(rest, JSON.stringify(tie), tie.updatedAt).run();
    // Push: tell members who chose "Interclub live scores" when a match starts, a game finishes, or the match ends.
    const msg = interclubMessage(prev ? JSON.parse(prev.data) : null, tie);
    if (msg && ctx) ctx.waitUntil(notify(env, "interclub", msg).catch(() => {}));
    return json(env, 200, { tie });
  }
  if (request.method === "DELETE") {
    await env.DB.prepare("DELETE FROM ties WHERE id = ?1").bind(rest).run();
    return json(env, 200, { ok: true });
  }
  return json(env, 405, { error: "Not allowed." });
}

// Best-of series by name (e.g. the "69R" Qualifier), for the Results tab. Names are matched loosely:
// entities decoded, quotes and spaces ignored, case-insensitive. The most recently updated match wins.
const normName = (s) => decodeEntities(s).toLowerCase().replace(/["'\u201c\u201d\u2018\u2019\s]/g, "");
export async function seriesByName(query, env, fetchImpl = fetch) {
  const q = normName(query);
  if (!q) throw new Error("No series name given.");
  const list = await callMsb("competitions_bestof_list", new URLSearchParams(), env, fetchImpl);
  const hit = (list.series || []).filter((x) => normName(x.name).includes(q)).sort((a, b) => String(b.lastUpdated).localeCompare(String(a.lastUpdated)))[0];
  if (!hit) return { found: false, query };
  const r = await callMsb("competition_bestof_result", new URLSearchParams({ Series_ID: String(hit.seriesId) }), env, fetchImpl);
  const asAt = ((r.details || []).find((d) => /as at /i.test(d)) || "").replace(/^.*as at /i, "");
  const rows = (r.sections || []).flatMap((sec) => (sec.players || []).map((p) => ({
    section: decodeEntities(sec.title || ""), position: p.position, name: displayName(p.player?.name), id: p.player?.playerId ?? null,
    count: p.count, scores: p.bestScores || null, min: p.min ?? null, max: p.max ?? null, total: p.total,
  })));
  return { found: true, name: decodeEntities(r.name || hit.name).trim(), seriesId: hit.seriesId, lastUpdated: hit.lastUpdated, numBestScores: hit.numBestScores,
    isGrossScores: !!hit.isGrossScores, details: (r.details || []).map(decodeEntities), notes: (r.notes || []).map(decodeEntities), asAt, declareDate: list.declareDate || "", rows };
}

function cors(env, extra = {}) {
  return {
    "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN || "*",
    "Access-Control-Allow-Headers": "X-App-Code, X-Captain-Code, Content-Type",
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Content-Type": "application/json; charset=utf-8",
    ...extra,
  };
}
const MEMO = new Map();
const json = (env, status, body) => new Response(JSON.stringify(body), { status, headers: cors(env) });

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") return new Response(null, { headers: cors(env) });
    const url0 = new URL(request.url);
    // One address for the app: send the old workers.dev address and www. to https://mounttemplegolf.app.
    // /api/ keeps answering on every address so a copy of the app still open on the old one doesn't break.
    const canon = env.APP_HOST;
    if (canon && url0.hostname !== canon && (url0.hostname.endsWith(".workers.dev") || url0.hostname === "www." + canon) && !url0.pathname.startsWith("/api/")) {
      return Response.redirect(`https://${canon}${url0.pathname}${url0.search}`, 302);
    }
    if (!url0.pathname.startsWith("/api/")) return env.ASSETS ? env.ASSETS.fetch(request) : new Response("Not found", { status: 404 });
    if (url0.pathname === "/api/interclub" || url0.pathname.startsWith("/api/interclub/")) {
      try { return await interclub(request, env, url0, ctx); } catch (e) { return json(env, 500, { error: "Match service error." }); }
    }
    if (url0.pathname.startsWith("/api/push/")) {
      try { return await pushRoutes(request, env, url0, { json: (st, b) => json(env, st, b), sameCode, ctx }); }
      catch (e) { return json(env, 500, { error: "Notification service error." }); }
    }
    if (request.method !== "GET") return json(env, 405, { error: "Only GET is allowed." });
    if (!env.MSB_CWID || !env.MSB_SECRET_KEY) return json(env, 503, { error: "Server not set up yet: add MSB_CWID and MSB_SECRET_KEY." });
    if (env.APP_ACCESS_CODE && request.headers.get("X-App-Code") !== env.APP_ACCESS_CODE) {
      return json(env, 401, { error: "Club access code needed." });
    }

    const url = new URL(request.url);
    const m = url.pathname.match(/^\/api\/([a-z_]+)$/);
    if (!m) return json(env, 404, { error: "Unknown address." });
    const endpoint = m[1];
    if (LOGIN_ONLY.includes(endpoint)) {
      return json(env, 403, { error: "This needs a member login. Handicap information can only be shown to a member logged in with their own account (Master Scoreboard licence)." });
    }
    const isLeague = endpoint === "winter_league", isSeries = endpoint === "series";
    if (!isLeague && !isSeries && !ALLOWED[endpoint]) return json(env, 404, { error: "Unknown data type." });
    const seriesName = isSeries ? String(url.searchParams.get("name") || "").slice(0, 80) : "";
    if (isSeries && !seriesName.trim()) return json(env, 400, { error: "Add ?name= with the series name." });

    let target;
    try {
      target = isLeague ? new URL("https://cache.local/winter_league")
        : isSeries ? new URL(`https://cache.local/series?name=${encodeURIComponent(normName(seriesName))}`)
        : buildUrl(endpoint, env.MSB_CWID, url.searchParams);
    } catch (e) { return json(env, 400, { error: e.message }); }

    // Cache: reuse a recent answer, refresh when stale, fall back to the last good copy if Master Scoreboard is down.
    // Two layers: this server's memory (always works), then Cloudflare's cache (on custom domains).
    const cacheKeyStr = `https://cache.local/${endpoint}?${target.searchParams.toString()}`;
    const cacheKey = new Request(cacheKeyStr);
    const cache = typeof caches !== "undefined" ? caches.default : null;
    const fresh = FRESH[endpoint] ?? FRESH.default;
    let stored = MEMO.get(cacheKeyStr) || null;
    if (!stored && cache) { try { const hit = await cache.match(cacheKey); stored = hit ? await hit.json() : null; } catch {} }
    if (stored && (Date.now() - stored.fetchedAt) / 1000 < fresh) return json(env, 200, { ...stored, cached: true });

    try {
      const data = isLeague ? await winterLeague(env) : isSeries ? await seriesByName(seriesName, env) : await callMsb(endpoint, url.searchParams, env);
      stored = { source: "Master Scoreboard", endpoint, fetchedAt: Date.now(), data };
      MEMO.set(cacheKeyStr, stored);
      if (cache) ctx.waitUntil(cache.put(cacheKey, new Response(JSON.stringify(stored), { headers: { "Cache-Control": "max-age=604800" } })).catch(() => {}));
      return json(env, 200, stored);
    } catch (e) {
      if (stored) return json(env, 200, { ...stored, stale: true });
      return json(env, 502, { error: "Couldn't reach Master Scoreboard. Please try again shortly." });
    }
  },
  // Every 15 minutes (wrangler.jsonc "triggers"): look for newly published results and send notifications.
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(checkForUpdates(env).catch((e) => console.log("update check failed", e && e.message)));
  },
};

// ---------------------------------------------------------------------------
// Update check for push notifications (runs on the 15-minute schedule, 7am to 10pm Irish time only).
// Uses the same rules and the same few API calls as the app: the closed competitions list and the
// best-of series. Nothing is sent the first time (it only learns what is already published).
// ---------------------------------------------------------------------------
export function dublinHour(now = new Date()) {
  return Number(new Intl.DateTimeFormat("en-GB", { timeZone: "Europe/Dublin", hour: "numeric", hourCycle: "h23" }).format(now));
}
const shortDate = (d) => { const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(d || ""); if (!m) return d || ""; const dt = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3])); return `${["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][dt.getUTCDay()]} ${+m[3]} ${["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][+m[2] - 1]}`; };
export function teamTable(wl) {
  const sum = (a) => a.reduce((n, x) => n + (Number(x.p) || 0), 0);
  return wl.teams.map((t) => ({ name: t.name, total: t.players.reduce((n, p) => n + sum(p.front) + sum(p.back), 0) })).sort((a, b) => b.total - a.total || a.name.localeCompare(b.name));
}
export async function checkForUpdates(env, { fetchImpl = fetch, now = new Date(), send = notify } = {}) {
  if (!env.DB || !env.MSB_SECRET_KEY || !env.VAPID_PRIVATE_JWK) return { skipped: "not set up" };
  const h = dublinHour(now);
  if (h < 7 || h >= 22) return { skipped: "quiet hours" };
  const out = { results: 0, winter: false, series: 0 };

  // 1. New competition results (Men's, Ladies or both).
  const list = await callMsb("competitions_closed_list", new URLSearchParams({ Count: "15" }), env, fetchImpl);
  const comps = (list.competitions || []).filter((c) => c.compId != null);
  const seen = await getState(env, "seen_comps");
  const ids = comps.map((c) => c.compId);
  if (seen) {
    const fresh = comps.filter((c) => !seen.includes(c.compId));
    for (const [section, gender] of [["men", "Male"], ["ladies", "Female"]]) {
      const mine = fresh.filter((c) => c.gender === gender || c.gender === "Both" || !c.gender);
      if (!mine.length) continue;
      const names = mine.map((c) => decodeEntities(c.name).trim());
      const body = mine.length === 1 ? `${names[0]} · ${shortDate(mine[0].date)}` : `${names.slice(0, 3).join(", ")}${names.length > 3 ? ` and ${names.length - 3} more` : ""}`;
      await send(env, "results", { title: mine.length === 1 ? "Results are in" : `${mine.length} new results`, body, url: "#results-res", tag: "results" }, { section, fetchImpl });
      out.results += mine.length;
    }
  }
  await setState(env, "seen_comps", [...new Set([...ids, ...(seen || [])])].slice(0, 80));

  // 2. Best-of series: the Winter League (both series) and the "69R" Qualifier.
  const bl = await callMsb("competitions_bestof_list", new URLSearchParams(), env, fetchImpl);
  const series = (bl.series || []).map((x) => ({ id: x.seriesId, name: decodeEntities(x.name).trim(), at: String(x.lastUpdated || "") }));
  const stamps = Object.fromEntries(series.map((x) => [x.id, x.at]));
  // lastUpdated is only a date, so a publish is spotted by the list's declareDate (date and time) changing,
  // and the Winter League message is only sent if the table itself changed.
  const before = await getState(env, "series_stamps");
  const lastDeclare = await getState(env, "bestof_declare");
  await setState(env, "series_stamps", stamps);
  await setState(env, "bestof_declare", String(bl.declareDate || ""));
  const changed = before ? series.filter((x) => before[x.id] !== undefined && before[x.id] !== x.at) : [];
  const republished = lastDeclare !== null && lastDeclare !== String(bl.declareDate || "");
  const wlNames = [(env.WL_FRONT || WL_FRONT).toLowerCase(), (env.WL_BACK || WL_BACK).toLowerCase()];
  const lastSig = await getState(env, "wl_sig");
  if (lastSig === null || republished || changed.some((x) => wlNames.includes(x.name.toLowerCase()))) {
    const t = teamTable(await winterLeague(env, fetchImpl));
    const sig = t.map((x) => `${x.name}:${x.total}`).join("|");
    if (lastSig !== null && sig !== lastSig) {
      const body = t.length >= 3 ? `${t[0].name} lead on ${t[0].total} · ${t[1].name} ${t[1].total} · ${t[2].name} ${t[2].total}` : "The table has changed.";
      await send(env, "winter", { title: "Winter League updated", body, url: "#results-wl", tag: "winter" }, { section: "men", fetchImpl });
      out.winter = true;
    }
    await setState(env, "wl_sig", sig);
  }
  if (!before) return out;
  for (const x of changed.filter((x) => /69\s*r?\b|qualif/i.test(x.name) && !wlNames.includes(x.name.toLowerCase()))) {
    await send(env, "results", { title: `${x.name} updated`, body: "New scores are in. Net 69 or lower qualifies.", url: "#results-res", tag: "series-" + x.id }, { section: "men", fetchImpl });
    out.series++;
  }
  return out;
}
