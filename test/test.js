import assert from "node:assert/strict";
import worker, { seriesByName, validateTie, interclub, winterLeague, displayName, getToken, resetTokenCache, TOKEN_MAX_AGE, makeToken, sanitize, buildUrl, callMsb, displayHandicap, LOGIN_ONLY, USER_AGENT } from "../src/worker.js";
import { createHmac } from "node:crypto";

// 1. JWT: structure, claims and HS256 signature checked independently with Node's crypto
const tok = await makeToken("4277", "test-secret", 1797880000);
const [h, p, s] = tok.split(".");
const dec = x => JSON.parse(Buffer.from(x, "base64url").toString());
assert.deepEqual(dec(h), { alg: "HS256", typ: "JWT" });
assert.deepEqual(dec(p), { aud: "msb-api", iss: "4277", iat: 1797880000 });
assert.equal(s, createHmac("sha256", "test-secret").update(`${h}.${p}`).digest("base64url"));

// 2. Handicaps, national IDs and licence text are stripped, deep in nested objects too
const raw = { licenceRestrictions: "x", declareDate: "d", scorecards: [{ player1: { playerId: 1, name: "Palmer, Russell", handicap: "+2.2", nationalId: "1", homeClub: "Mount Temple" } }] };
const clean = sanitize(raw);
assert.ok(!JSON.stringify(clean).includes("handicap") && !JSON.stringify(clean).includes("nationalId") && !("licenceRestrictions" in clean));
assert.equal(clean.scorecards[0].player1.name, "Palmer, Russell");

// 3. Only known endpoints and parameters are passed on; bad values are refused
assert.equal(buildUrl("handicap_list", 4277, new URLSearchParams()), null);
assert.equal(buildUrl("competitions_closed_list", 4277, new URLSearchParams("Gender=M&Count=10&evil=1")).toString(),
  "https://www.masterscoreboard.co.uk/api/public/v1/competitions_closed_list.php?CWID=4277&Count=10&Gender=M");
assert.throws(() => buildUrl("competitions_closed_list", 4277, new URLSearchParams("Date=yesterday")));

// 4. Each call sends Bearer token and User-Agent
let seen;
const fakeFetch = async (url, init) => { seen = { url, init }; return { ok: true, json: async () => raw }; };
const out = await callMsb("competitions_closed_list", new URLSearchParams("Gender=M"), { MSB_CWID: "4277", MSB_SECRET_KEY: "k" }, fakeFetch);
assert.match(seen.init.headers.Authorization, /^Bearer [\w-]+\.[\w-]+\.[\w-]+$/);
assert.equal(seen.init.headers["User-Agent"], USER_AGENT);
assert.ok(!JSON.stringify(out).includes("handicap"));

// 5. Plus handicap display format, for when member logins exist
assert.equal(displayHandicap("+2.1"), "+2.1"); assert.equal(displayHandicap("-2.1"), "+2.1"); assert.equal(displayHandicap("12.4"), "12.4");

// 6. The Worker refuses login-only endpoints, checks the access code, and needs settings
globalThis.caches = { default: { match: async () => null, put: async () => {} } };
const env = { MSB_CWID: "4277", MSB_SECRET_KEY: "k", ALLOWED_ORIGIN: "https://app.example" };
const ctx = { waitUntil() {} };
for (const ep of LOGIN_ONLY) assert.equal((await worker.fetch(new Request(`https://x/api/${ep}`), env, ctx)).status, 403);
assert.equal((await worker.fetch(new Request("https://x/api/fixture_list"), { ...env, APP_ACCESS_CODE: "club" }, ctx)).status, 401);
assert.equal((await worker.fetch(new Request("https://x/api/fixture_list"), {}, ctx)).status, 503);
assert.equal((await worker.fetch(new Request("https://x/api/nonsense"), env, ctx)).status, 404);

// 7. Token freshness (HandicapMaster: regenerate at least every 30 seconds)
resetTokenCache();
const t0 = await getToken("4277", "k", { now: 1000 });
assert.equal(await getToken("4277", "k", { now: 1000 + TOKEN_MAX_AGE - 1 }), t0);        // reused within 20 s
const t1 = await getToken("4277", "k", { now: 1000 + TOKEN_MAX_AGE });
assert.notEqual(t1, t0);                                                                   // regenerated at 20 s
assert.equal(dec(t1.split(".")[1]).iat, 1000 + TOKEN_MAX_AGE);
assert.ok(TOKEN_MAX_AGE < 30);
assert.notEqual(await getToken("4277", "k", { now: 1000 + TOKEN_MAX_AGE, force: true }), undefined);

// 8. A refused call is retried once with a brand-new token
resetTokenCache();
let calls = [];
const flaky = async (url, init) => { calls.push(init.headers.Authorization); return calls.length === 1 ? { ok: false, status: 401 } : { ok: true, status: 200, json: async () => ({}) }; };
await callMsb("fixture_list", new URLSearchParams(), { MSB_CWID: "4277", MSB_SECRET_KEY: "k" }, flaky);
assert.equal(calls.length, 2);

// 9. Winter League from the two best-of series, with teams matched by playerId
const fakeSeries = async (url) => {
  const u = new URL(url); const ep = u.pathname.split("/").pop();
  const body = ep === "competitions_bestof_list.php"
    ? { declareDate: "2026-12-21T19:28:00+00:00", series: [{ seriesId: 36, name: "Winter League Front 9 2026" }, { seriesId: 37, name: "Winter League Back 9 2026" }] }
    : u.searchParams.get("Series_ID") === "36"
      ? { details: ["Best 4 Rounds Competition", "Position of competition as at Monday, 21 December 2026"], sections: [{ players: [{ player: { playerId: 1, name: "O&#39; Hanlon, Danny", handicap: "9.9" }, bestScores: [21, 22, 23, 23], total: 89 }, { player: { playerId: 9, name: "Solo, Sam" }, bestScores: [10], total: 10 }] }] }
      : { details: [], sections: [{ players: [{ player: { playerId: 1, name: "O&#39; Hanlon, Danny" }, bestScores: [20, 21], total: 41 }] }] };
  return { ok: true, status: 200, json: async () => body };
};
const wl = await winterLeague({ MSB_CWID: "4277", MSB_SECRET_KEY: "k" }, fakeSeries, [{ name: "Team A", players: [{ id: 1, name: "Danny" }, { id: null, name: "New Player" }] }]);
assert.equal(wl.meta.asAt, "Monday, 21 December 2026");
assert.equal(wl.teams[0].players[0].name, "Danny O' Hanlon");
assert.deepEqual(wl.teams[0].players[0].front.map(c => c.p), [21, 22, 23, 23]);
assert.deepEqual(wl.teams[0].players[0].back.map(c => c.p), [20, 21]);
assert.equal(wl.teams[0].players[1].front.length, 0);
assert.equal(wl.free.length, 1); assert.equal(wl.free[0].name, "Sam Solo");
assert.ok(!JSON.stringify(wl).includes("handicap"));
assert.equal(displayName("&quot;69 R&quot;"), '"69 R"');

// 10. Interclub: validation strips extras, keeps only our players, needs the captain code to write
const tie = validateTie({ opponent: "  Athlone GC ", competition: "Jimmy Bruen", legs: [{ venue: "away", date: "2027-03-01", status: "live", games: [{ venue: "away", format: "fourball", players: ["A", "B", "C"], history: ["W", "X", "L", "H"], result: "nope", oppNames: ["X"] }, { venue: "elsewhere" }] }, { venue: "home" }, { venue: "home" }] }, "tie-123456");
assert.equal(tie.opponent, "Athlone GC"); assert.equal(tie.legs.length, 2);
assert.deepEqual(tie.legs[0].games[0].players, ["A", "B"]); assert.deepEqual(tie.legs[0].games[0].history, ["W", "L", "H"]);
assert.equal(tie.legs[0].games[0].result, null); assert.equal(tie.legs[0].games[0].venue, "away"); assert.equal(tie.legs[0].games[1].venue, "home"); assert.ok(!JSON.stringify(tie).includes("oppNames"));
assert.throws(() => validateTie({ opponent: "", legs: [{}] }, "tie-123456"));
const store = new Map();
const fakeDB = { prepare: (sql) => ({ bind: (...a) => ({ run: async () => { if (sql.startsWith("INSERT")) store.set(a[0], a[1]); if (sql.startsWith("DELETE")) store.delete(a[0]); }, first: async () => (store.has(a[0]) ? { data: store.get(a[0]) } : null) }), run: async () => {}, all: async () => ({ results: [...store.values()].map((d) => ({ data: d })) }) }) };
const ienv = { DB: fakeDB, CAPTAIN_CODE: "secret-code", MSB_CWID: "4277", MSB_SECRET_KEY: "k" };
const put = (code) => worker.fetch(new Request("https://x/api/interclub/tie-123456", { method: "PUT", headers: { "X-Captain-Code": code, "Content-Type": "application/json" }, body: JSON.stringify({ opponent: "Athlone GC", legs: [{ games: [] }] }) }), ienv, ctx);
assert.equal((await put("wrong")).status, 401);
assert.equal((await put("secret-code")).status, 200);
const listed = await (await worker.fetch(new Request("https://x/api/interclub"), ienv, ctx)).json();
assert.equal(listed.ties[0].opponent, "Athlone GC");

// 11. Series by name: loose matching ("69" Qualifier finds &quot;69R&quot; Qualifer 26), handicaps stripped
const fakeS = async (url) => { const u = new URL(url), ep = u.pathname.split("/").pop();
  const body = ep === "competitions_bestof_list.php" ? { declareDate: "d", series: [{ seriesId: 38, name: "&quot;69R&quot; Qualifer 26", lastUpdated: "2026-12-13", numBestScores: 1 }, { seriesId: 36, name: "Winter League Front 9 2026", lastUpdated: "2026-12-21" }] }
    : { name: "&quot;69R&quot; Qualifer 26", details: ["Best 1 Rounds Competition", "Position of competition as at Sunday, 13 December 2026"], sections: [{ title: "", players: [{ position: 1, player: { playerId: 258, name: "Maloney, Tony", handicap: "5.1" }, count: 1, bestScores: [64], total: 64 }] }] };
  return { ok: true, status: 200, json: async () => body }; };
const s69 = await seriesByName('"69R" Qualif', { MSB_CWID: "4277", MSB_SECRET_KEY: "k" }, fakeS);
assert.equal(s69.found, true); assert.equal(s69.name, '"69R" Qualifer 26'); assert.equal(s69.rows[0].name, "Tony Maloney"); assert.equal(s69.asAt, "Sunday, 13 December 2026");
assert.ok(!JSON.stringify(s69).includes("handicap"));
assert.equal((await seriesByName("no such series", { MSB_CWID: "4277", MSB_SECRET_KEY: "k" }, fakeS)).found, false);

console.log("All checks passed");
