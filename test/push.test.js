// Push notification checks. Run: node test/push.test.js   (Node 22+, uses the built-in node:sqlite as a stand-in for D1)
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { createECDH, createDecipheriv, hkdfSync, createVerify, createPublicKey } from "node:crypto";
import { encryptPayload, vapidAuth, validSubscription, pushRoutes, notify, interclubMessage, gameState, b64u, unb64u, cleanMessage, internalToken } from "../src/push.js";
import worker, { checkForUpdates, dublinHour, teamTable } from "../src/worker.js";

// D1 stand-in
function d1() {
  const db = new DatabaseSync(":memory:");
  const wrap = (sql, args = []) => ({
    bind: (...a) => wrap(sql, a),
    run: async () => { db.prepare(sql).run(...args); return { success: true }; },
    first: async () => db.prepare(sql).get(...args) ?? null,
    all: async () => ({ results: db.prepare(sql).all(...args) }),
  });
  return { prepare: (sql) => wrap(sql), raw: db };
}

// A pretend phone: its own keys, and a decrypter that follows RFC 8291 independently of push.js.
function phone(host = "fcm.googleapis.com") {
  const ecdh = createECDH("prime256v1"); ecdh.generateKeys();
  const auth = Buffer.from(Array.from({ length: 16 }, (_, i) => i * 7 + 3));
  const sub = { endpoint: `https://${host}/fcm/send/abc${Math.random().toString(36).slice(2)}`, keys: { p256dh: b64u(ecdh.getPublicKey()), auth: b64u(auth) } };
  const decrypt = (body) => {
    body = Buffer.from(body);
    const salt = body.subarray(0, 16), idlen = body[20], asPub = body.subarray(21, 21 + idlen), ct = body.subarray(21 + idlen);
    const shared = ecdh.computeSecret(asPub);
    const ikm = Buffer.from(hkdfSync("sha256", shared, auth, Buffer.concat([Buffer.from("WebPush: info\0"), ecdh.getPublicKey(), asPub]), 32));
    const cek = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0"), 16));
    const nonce = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0"), 12));
    const d = createDecipheriv("aes-128-gcm", cek, nonce); d.setAuthTag(ct.subarray(ct.length - 16));
    const plain = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
    assert.equal(plain[plain.length - 1], 2, "last-record delimiter");
    return JSON.parse(plain.subarray(0, plain.length - 1).toString());
  };
  return { sub, decrypt };
}

// Club VAPID key for the tests
const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
const pub = b64u(await crypto.subtle.exportKey("raw", kp.publicKey));
const env = () => ({ DB: d1(), VAPID_PUBLIC_KEY: pub, VAPID_PRIVATE_JWK: JSON.stringify({ kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d }), CAPTAIN_CODE: "Hole-test", ALLOWED_ORIGIN: "https://app.example" });

// 1. Encryption round trip
{
  const p = phone();
  const body = await encryptPayload(new TextEncoder().encode(JSON.stringify({ title: "Hi", body: "Test ✓" })), p.sub.keys.p256dh, p.sub.keys.auth);
  assert.deepEqual(p.decrypt(body), { title: "Hi", body: "Test ✓" });
  assert.equal(new DataView(body.buffer).getUint32(16), 4096);
}

// 2. VAPID header: ES256 JWT for the push service origin, verifiable with the public key
{
  const e = env();
  const h = await vapidAuth("https://fcm.googleapis.com/fcm/send/x", e, 1_800_000_000);
  const m = h.match(/^vapid t=([^,]+), k=(.+)$/); assert.ok(m);
  assert.equal(m[2], pub);
  const [hd, pl, sig] = m[1].split(".");
  const payload = JSON.parse(Buffer.from(pl, "base64url"));
  assert.equal(payload.aud, "https://fcm.googleapis.com"); assert.equal(payload.exp, 1_800_000_000 + 43200); assert.equal(payload.sub, "https://app.example");
  assert.equal(JSON.parse(Buffer.from(hd, "base64url")).alg, "ES256");
  const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, kp.publicKey, Buffer.from(sig, "base64url"), new TextEncoder().encode(hd + "." + pl));
  assert.ok(ok, "signature verifies");
  assert.equal(await vapidAuth("https://fcm.googleapis.com/fcm/send/y", e, 1_800_000_100), h, "token reused for the same service");
}

// 3. Only real push services are accepted
{
  assert.ok(validSubscription(phone().sub));
  assert.ok(validSubscription(phone("web.push.apple.com").sub));
  assert.equal(validSubscription(phone("evil.example.com").sub), null);
  assert.equal(validSubscription({ endpoint: "http://fcm.googleapis.com/x", keys: phone().sub.keys }), null);
  assert.equal(validSubscription({ endpoint: "https://fcm.googleapis.com/x", keys: { p256dh: "abc", auth: "def" } }), null);
  assert.equal(cleanMessage({ url: "javascript:alert(1)" }).url, "#home");
}

// 4. Routes: subscribe, topics, test message, notice (admin), stats, gone devices removed
{
  const e = env();
  const call = async (method, path, body, headers = {}) => {
    const r = await worker.fetch(new Request("https://app.example" + path, { method, headers: { "Content-Type": "application/json", ...headers }, body: body ? JSON.stringify(body) : undefined }), e, { waitUntil() {} });
    return { status: r.status, j: await r.json() };
  };
  assert.equal((await call("GET", "/api/push/key")).j.key, pub);
  const a = phone(), b = phone("web.push.apple.com"), c = phone();
  assert.equal((await call("POST", "/api/push/subscribe", { subscription: a.sub, topics: ["results", "interclub", "bogus"], section: "men" })).j.topics.join(), "results,interclub");
  await call("POST", "/api/push/subscribe", { subscription: b.sub, topics: ["notices", "results"], section: "ladies" });
  await call("POST", "/api/push/subscribe", { subscription: c.sub, topics: ["notices"], section: "men" });
  assert.equal((await call("POST", "/api/push/subscribe", { subscription: { endpoint: "https://evil.example/x", keys: a.sub.keys }, topics: [] })).status, 400);

  const sent = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    sent.push({ url, init });
    if (url === c.sub.endpoint) return new Response("", { status: 410 });
    return new Response("", { status: 201 });
  };
  try {
    // test message goes only to that device
    assert.equal((await call("POST", "/api/push/test", { endpoint: a.sub.endpoint })).status, 200);
    assert.equal(sent.length, 1); assert.equal(sent[0].url, a.sub.endpoint);
    assert.equal(sent[0].init.headers["Content-Encoding"], "aes128gcm"); assert.match(sent[0].init.headers.Authorization, /^vapid t=/);
    assert.equal(a.decrypt(sent[0].init.body).title, "Mount Temple Golf Club");
    assert.equal(sent[0].init.headers.Urgency, "high");
    assert.equal((await call("POST", "/api/push/test", { endpoint: "https://fcm.googleapis.com/unknown" })).status, 404);

    // admin only
    assert.equal((await call("POST", "/api/push/notice", { body: "Course closed" })).status, 401);
    assert.equal((await call("GET", "/api/push/stats", null, { "X-Captain-Code": "nope" })).status, 401);
    sent.length = 0;
    const n = await call("POST", "/api/push/notice", { title: "Course update", body: "Course closed today due to frost." }, { "X-Captain-Code": "Hole-test" });
    assert.equal(n.status, 200); assert.equal(n.j.sent, 1);       // b gets it; c is gone (410)
    assert.deepEqual(sent.map((s) => s.url).sort(), [b.sub.endpoint, c.sub.endpoint].sort());
    const got = b.decrypt(sent.find((s) => s.url === b.sub.endpoint).init.body);
    assert.equal(got.title, "Course update"); assert.equal(got.body, "Course closed today due to frost.");
    const nh = sent.find((x) => x.url === b.sub.endpoint).init.headers; assert.equal(nh.Urgency, "high"); assert.equal(nh.TTL, "86400");
    const st = await call("GET", "/api/push/stats", null, { "X-Captain-Code": "Hole-test" });
    assert.equal(st.j.devices, 2, "the gone device was removed"); assert.equal(st.j.topics.results, 2); assert.equal(st.j.ladies, 1);

    // section filter
    sent.length = 0;
    await notify(e, "results", { title: "x", body: "y" }, { section: "ladies" });
    assert.deepEqual(sent.map((s) => s.url), [b.sub.endpoint]);

    // results are normal urgency, kept for 12 hours
    assert.equal(sent[0].init.headers.Urgency, "normal"); assert.equal(sent[0].init.headers.TTL, "43200");
    // the push service replaced b's address: choices carry over to the new one
    const b2 = phone("web.push.apple.com");
    assert.equal((await call("POST", "/api/push/resubscribe", { oldEndpoint: b.sub.endpoint, subscription: b2.sub })).status, 200);
    const rows = e.DB.raw.prepare("SELECT endpoint, topics, section FROM push_subs").all();
    assert.ok(rows.some((r) => r.endpoint === b2.sub.endpoint && r.topics === ",notices,results," && r.section === "ladies"));
    assert.ok(!rows.some((r) => r.endpoint === b.sub.endpoint));
    assert.equal((await call("POST", "/api/push/resubscribe", { oldEndpoint: "https://fcm.googleapis.com/nope", subscription: phone().sub })).status, 404);
    // unsubscribe
    await call("POST", "/api/push/unsubscribe", { endpoint: a.sub.endpoint });
    assert.equal((await call("GET", "/api/push/stats", null, { "X-Captain-Code": "Hole-test" })).j.devices, 1);

    // internal batch endpoint needs the internal token
    assert.equal((await call("POST", "/api/push/_batch", { subs: [], msg: {} })).status, 403);
    assert.equal((await call("POST", "/api/push/_batch", { subs: [], msg: {} }, { "X-Push-Internal": await internalToken(e) })).status, 200);
  } finally { globalThis.fetch = realFetch; }
}

// 5. Large sends fan out in batches through SELF
{
  const e = env();
  const phones = Array.from({ length: 45 }, () => phone());
  for (const p of phones) await worker.fetch(new Request("https://app.example/api/push/subscribe", { method: "POST", body: JSON.stringify({ subscription: p.sub, topics: ["notices"], section: "men" }) }), e, { waitUntil() {} });
  const batches = [];
  e.SELF = { fetch: async (url, init) => { batches.push(JSON.parse(init.body).subs.length); assert.equal(init.headers["X-Push-Internal"], await internalToken(e)); return new Response(JSON.stringify({ sent: JSON.parse(init.body).subs.length })); } };
  const r = await notify(e, "notices", { title: "t", body: "b" });
  assert.deepEqual(batches, [10, 10, 10, 10, 5]); assert.equal(r.sent, 45);
}

// 6. Interclub messages
{
  const g = (id, players, history, result = null) => ({ id, venue: "home", format: "fourball", players, history: history.split(""), result });
  const tie = (status, games) => ({ id: "tie-1", opponent: "Athlone", legs: [{ leg: 1, status, games }] });
  assert.equal(gameState(g("g1", [], "WWWWHH")).res, null);
  assert.equal(gameState(g("g1", [], "WWWWWWWWWWHH")).res, "won");
  assert.equal(gameState(g("g1", [], "WWWWWWWWWWHH")).margin, " 10&6");
  const before = tie("upcoming", [g("g1", ["TJ Doyle", "PJ McCormack"], ""), g("g2", ["A", "B"], "")]);
  const live = tie("live", [g("g1", ["TJ Doyle", "PJ McCormack"], ""), g("g2", ["A", "B"], "")]);
  assert.equal(interclubMessage(before, live).title, "Interclub v Athlone is under way");
  const mid = tie("live", [g("g1", ["TJ Doyle", "PJ McCormack"], "WWWWHHWWHWHHW"), g("g2", ["A", "B"], "LH")]);
  const m1 = interclubMessage(live, mid);
  assert.equal(m1.body, "TJ Doyle & PJ McCormack won 8&5. Mount Temple 1 – 0 Athlone"); assert.equal(m1.url, "#results-ic"); assert.equal(m1.tag, "ic-tie-1");
  const mid2 = tie("live", [mid.legs[0].games[0], g("g2", ["A", "B"], "LHL")]);
  assert.equal(interclubMessage(mid, mid2), null, "no message for a hole in progress");
  const fin = tie("finished", [mid.legs[0].games[0], g("g2", ["A", "B"], "LHL", "halved")]);
  assert.deepEqual([interclubMessage(mid2, fin).title, interclubMessage(mid2, fin).body], ["Full time v Athlone", "Mount Temple win. Mount Temple 1½ – ½ Athlone"]);
  assert.ok(!JSON.stringify(interclubMessage(mid2, fin)).includes("handicap"));
}

// 7. Scheduled check: learns first, then reports new results and Winter League changes; quiet at night
{
  const e = { ...env(), MSB_CWID: "4277", MSB_SECRET_KEY: "k" };
  let comps = [{ compId: 1, name: "Sunday Stableford", date: "2026-12-20", gender: "Male" }];
  let stamps = { 36: "2026-12-21", 37: "2026-12-21", 38: "2026-12-13" }, declare = "2026-12-21T19:28:00+00:00", p1 = [20, 20];
  const team = (n, pts) => ({ player: { playerId: n, name: `P${n}, X` }, bestScores: pts });
  const fakeMsb = async (url) => {
    const ep = new URL(url).pathname.split("/").pop().replace(".php", "");
    const body = ep === "competitions_closed_list" ? { declareDate: "x", competitions: comps }
      : ep === "competitions_bestof_list" ? { declareDate: declare, series: [{ seriesId: 36, name: "Winter League Front 9 2026", lastUpdated: stamps[36] }, { seriesId: 37, name: "Winter League Back 9 2026", lastUpdated: stamps[37] }, { seriesId: 38, name: "&quot;69R&quot; Qualifer 26", lastUpdated: stamps[38] }] }
      : { sections: [{ players: [team(21688705, p1), team(2, [10]), team(3, [5])] }], details: [] };
    return new Response(JSON.stringify(body), { status: 200 });
  };
  const teams = [{ name: "Team A", players: [{ id: 1 }] }, { name: "Team B", players: [{ id: 2 }] }, { name: "Team C", players: [{ id: 3 }] }];
  const sentMsgs = [];
  const send = async (_e, topic, msg, opts) => { sentMsgs.push({ topic, msg, section: opts.section }); return { sent: 1 }; };
  const noon = new Date("2026-12-23T12:00:00Z"), night = new Date("2026-12-23T23:30:00Z");
  assert.equal(dublinHour(noon), 12);
  assert.equal((await checkForUpdates(e, { fetchImpl: fakeMsb, now: night, send })).skipped, "quiet hours");
  await checkForUpdates(e, { fetchImpl: fakeMsb, now: noon, send });
  assert.equal(sentMsgs.length, 0, "first run only learns what is already published");
  comps = [{ compId: 2, name: "Ladies 9 Hole", date: "2026-12-23", gender: "Female" }, ...comps];
  stamps = { ...stamps, 36: "2026-12-23", 38: "2026-12-23" }; declare = "2026-12-23T12:00:00+00:00"; p1 = [20, 20, 25];
  await checkForUpdates(e, { fetchImpl: fakeMsb, now: noon, send });
  const byTopic = Object.fromEntries(sentMsgs.map((m) => [m.topic + ":" + (m.section || "all") + ":" + m.msg.title, m.msg]));
  assert.equal(byTopic["results:ladies:Results are in"].body, "Ladies 9 Hole · Wed 23 Dec");
  assert.ok(!Object.keys(byTopic).some((k) => k.startsWith("results:men:Results")), "a ladies' competition doesn't go to the men");
  assert.match(byTopic["winter:men:Winter League updated"].body, /^Team \d+ lead on \d+ · /);
  assert.equal(byTopic['results:men:"69R" Qualifer 26 updated'].url, "#results-res");
  sentMsgs.length = 0;
  await checkForUpdates(e, { fetchImpl: fakeMsb, now: noon, send });
  assert.equal(sentMsgs.length, 0, "nothing new, nothing sent");
  // A second publish on the same day: same dates, new declareDate, the table changes -> one Winter League message
  declare = "2026-12-23T18:00:00+00:00"; p1 = [20, 20, 25, 25];
  await checkForUpdates(e, { fetchImpl: fakeMsb, now: noon, send });
  assert.deepEqual(sentMsgs.map((m) => m.topic), ["winter"]);
  // Republished but the table is the same -> nothing
  sentMsgs.length = 0; declare = "2026-12-23T19:00:00+00:00";
  await checkForUpdates(e, { fetchImpl: fakeMsb, now: noon, send });
  assert.equal(sentMsgs.length, 0);
  assert.deepEqual(teamTable({ teams: [{ name: "X", players: [{ front: [{ p: 3 }], back: [{ p: 4 }] }] }] }), [{ name: "X", total: 7 }]);
  void teams;
}

// 8. Address: old addresses redirect to the app's domain; the API answers everywhere
{
  const e = { ...env(), APP_HOST: "mounttemplegolf.app", ASSETS: { fetch: async () => new Response("<html>app</html>") } };
  const go = (u) => worker.fetch(new Request(u), e, { waitUntil() {} });
  let r = await go("https://app.mounttemplegolf.workers.dev/?x=1#results");
  assert.equal(r.status, 302); assert.equal(r.headers.get("Location"), "https://mounttemplegolf.app/?x=1");
  r = await go("https://www.mounttemplegolf.app/manifest.webmanifest"); assert.equal(r.headers.get("Location"), "https://mounttemplegolf.app/manifest.webmanifest");
  r = await go("https://mounttemplegolf.app/"); assert.equal(r.status, 200); assert.equal(await r.text(), "<html>app</html>");
  r = await go("https://app.mounttemplegolf.workers.dev/api/push/key"); assert.equal(r.status, 200);
  r = await go("https://internal/api/push/_batch"); assert.notEqual(r.status, 302, "the internal batch call is never redirected");
}

console.log("All push checks passed");
