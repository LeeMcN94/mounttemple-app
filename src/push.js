// Mount Temple Golf Club app: push notifications (standard Web Push, no paid service).
//
// How it works
// - A member taps "Turn on notifications" in Settings. Their phone gives the app a "subscription"
//   (an address at Apple's, Google's or Mozilla's push service plus two keys), which is saved in D1.
// - When something happens (new results, Winter League changes, an interclub game finishes, a club
//   notice from the Admin area) this server encrypts a short message for each subscribed phone
//   (RFC 8291, aes128gcm) and posts it to that address, signed with the club's VAPID key (RFC 8292).
// - Addresses the push service reports as gone (404/410) are deleted.
//
// Settings
//   VAPID_PUBLIC_KEY       (plain variable in wrangler.jsonc) the public half, also given to the app.
//   VAPID_PRIVATE_JWK      (Cloudflare SECRET) the private half as a JSON Web Key. Never commit it.
//   VAPID_SUBJECT          optional contact for push services, defaults to the app's web address.
//
// Cloudflare free plan limits (50 outgoing requests and ~10 ms CPU per run) are respected by sending
// in batches of BATCH, each batch in its own run via the SELF service binding.

export const TOPICS = ["results", "winter", "interclub", "notices"];
export const SECTIONS = ["men", "ladies"];
export const BATCH = 10;   // up to 45 batches per send, so about 450 devices
const MAX_SUBS = 5000;
const enc = new TextEncoder();

// ---- small helpers ----------------------------------------------------------------------------
export const b64u = (buf) => {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = ""; for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
export const unb64u = (s) => {
  s = String(s || "").replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(s + "===".slice((s.length + 3) % 4));
  const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

// Only real push services, so the server can never be used to post to arbitrary addresses.
const PUSH_HOSTS = [/^fcm\.googleapis\.com$/, /^android\.googleapis\.com$/, /\.push\.apple\.com$/, /\.services\.mozilla\.com$/, /\.notify\.windows\.com$/];
export function validSubscription(s) {
  try {
    if (!s || typeof s !== "object") return null;
    const u = new URL(String(s.endpoint || ""));
    if (u.protocol !== "https:" || !PUSH_HOSTS.some((r) => r.test(u.hostname)) || u.href.length > 1000) return null;
    const p256dh = String(s.keys?.p256dh || ""), auth = String(s.keys?.auth || "");
    if (unb64u(p256dh).length !== 65 || unb64u(auth).length !== 16) return null;
    return { endpoint: u.href, p256dh, auth };
  } catch { return null; }
}

// ---- encryption (RFC 8291, aes128gcm) ---------------------------------------------------------
async function hkdf(salt, ikm, info, bytes) {
  const k = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, k, bytes * 8));
}
export async function newSenderKeys() {
  const kp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  return { kp, pub: new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey)) };
}
export async function encryptPayload(plain, p256dh, auth, sender, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const uaPub = unb64u(p256dh), authSecret = unb64u(auth);
  sender = sender || await newSenderKeys();
  const uaKey = await crypto.subtle.importKey("raw", uaPub, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, sender.kp.privateKey, 256));
  const ikm = await hkdf(authSecret, shared, concat(enc.encode("WebPush: info\0"), uaPub, sender.pub), 32);
  const cek = await hkdf(salt, ikm, enc.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, enc.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, concat(plain, new Uint8Array([2]))));
  const rs = new Uint8Array([0, 0, 16, 0]); // record size 4096
  return concat(salt, rs, new Uint8Array([sender.pub.length]), sender.pub, ct);
}

// ---- VAPID (RFC 8292): one signed token per push service, reused for up to 11 hours -----------
const VAPID_CACHE = new Map();
let vapidKey = null, vapidKeySrc = "";
async function signingKey(env) {
  if (!vapidKey || vapidKeySrc !== env.VAPID_PRIVATE_JWK) {
    const jwk = JSON.parse(env.VAPID_PRIVATE_JWK);
    vapidKey = await crypto.subtle.importKey("jwk", { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d }, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    vapidKeySrc = env.VAPID_PRIVATE_JWK;
  }
  return vapidKey;
}
export async function vapidAuth(endpoint, env, now = Math.floor(Date.now() / 1000)) {
  const aud = new URL(endpoint).origin;
  const hit = VAPID_CACHE.get(aud);
  if (hit && hit.exp - now > 3600) return hit.header;
  const exp = now + 12 * 3600;
  const part = (o) => b64u(enc.encode(JSON.stringify(o)));
  const unsigned = `${part({ typ: "JWT", alg: "ES256" })}.${part({ aud, exp, sub: env.VAPID_SUBJECT || env.ALLOWED_ORIGIN || "https://app.mounttemplegolf.workers.dev" })}`;
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, await signingKey(env), enc.encode(unsigned));
  const header = `vapid t=${unsigned}.${b64u(sig)}, k=${env.VAPID_PUBLIC_KEY}`;
  VAPID_CACHE.set(aud, { exp, header });
  return header;
}

// Message shown on the phone. Kept short: title, body, where a tap goes, and a tag so a newer
// message about the same thing replaces the older one instead of piling up.
export function cleanMessage(m) {
  const s = (v, n) => String(v ?? "").replace(/[\u0000-\u001f]/g, " ").trim().slice(0, n);
  const url = /^#[a-z-]{1,20}$/.test(m?.url || "") ? m.url : "#home";
  return { title: s(m?.title, 70) || "Mount Temple Golf Club", body: s(m?.body, 240), url, tag: s(m?.tag, 40) || undefined };
}

// How each kind of message is delivered. "high" wakes an Android phone from battery saving (Doze) straight away;
// TTL is how long the push service keeps trying a phone that's off, so a stale live score isn't delivered hours later.
export const DELIVERY = {
  interclub: { urgency: "high", ttl: 3600 },
  notices: { urgency: "high", ttl: 24 * 3600 },
  results: { urgency: "normal", ttl: 12 * 3600 },
  winter: { urgency: "normal", ttl: 12 * 3600 },
  test: { urgency: "high", ttl: 600 },
};
const delivery = (k) => DELIVERY[k] || { urgency: "normal", ttl: 6 * 3600 };

export async function sendOne(sub, msg, env, sender, fetchImpl = fetch, how = delivery()) {
  const ttl = how.ttl;
  const body = await encryptPayload(enc.encode(JSON.stringify(msg)), sub.p256dh, sub.auth, sender);
  const r = await fetchImpl(sub.endpoint, {
    method: "POST",
    headers: { Authorization: await vapidAuth(sub.endpoint, env), "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", TTL: String(ttl), Urgency: how.urgency },
    body,
  });
  return r.status;
}

// ---- storage ----------------------------------------------------------------------------------
const tablesReady = new WeakSet();
export async function ensureTables(env) {
  if (tablesReady.has(env.DB)) return;
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS push_subs (endpoint TEXT PRIMARY KEY, p256dh TEXT NOT NULL, auth TEXT NOT NULL, topics TEXT NOT NULL, section TEXT NOT NULL, created INTEGER NOT NULL, updated INTEGER NOT NULL)").run();
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS app_state (k TEXT PRIMARY KEY, v TEXT NOT NULL, updated INTEGER NOT NULL)").run();
  tablesReady.add(env.DB);
}
export async function getState(env, k) {
  await ensureTables(env);
  const r = await env.DB.prepare("SELECT v FROM app_state WHERE k = ?1").bind(k).first();
  return r ? JSON.parse(r.v) : null;
}
export async function setState(env, k, v) {
  await ensureTables(env);
  await env.DB.prepare("INSERT INTO app_state (k, v, updated) VALUES (?1, ?2, ?3) ON CONFLICT(k) DO UPDATE SET v = ?2, updated = ?3").bind(k, JSON.stringify(v), Date.now()).run();
}
export const topicList = (t) => (Array.isArray(t) ? t : []).filter((x) => TOPICS.includes(x));

// Send to everyone who chose a topic. section: "men" / "ladies" limits it to that section; null = everyone.
export async function notify(env, topic, message, { section = null, fetchImpl = fetch } = {}) {
  if (!env.DB || !env.VAPID_PRIVATE_JWK || !env.VAPID_PUBLIC_KEY) return { sent: 0, skipped: "not set up" };
  await ensureTables(env);
  let q = "SELECT endpoint, p256dh, auth FROM push_subs WHERE topics LIKE ?1";
  const args = [`%,${topic},%`];
  if (section) { q += " AND section = ?2"; args.push(section); }
  const { results } = await env.DB.prepare(q).bind(...args).all();
  const msg = cleanMessage(message);
  if (!results.length) return { sent: 0 };
  const chunks = [];
  for (let i = 0; i < results.length; i += BATCH) chunks.push(results.slice(i, i + BATCH));
  if (chunks.length === 1 || !env.SELF) {
    let sent = 0;
    for (const c of chunks.slice(0, 2)) sent += (await sendBatch(env, c, msg, fetchImpl, topic)).sent;
    return { sent };
  }
  // Fan out: each batch runs separately, so no single run goes over the free plan's limits.
  const token = await internalToken(env);
  const out = await Promise.all(chunks.slice(0, 45).map((c) => env.SELF.fetch("https://internal/api/push/_batch", {
    method: "POST", headers: { "Content-Type": "application/json", "X-Push-Internal": token }, body: JSON.stringify({ subs: c, msg, kind: topic }),
  }).then((r) => r.json()).catch(() => ({ sent: 0 }))));
  return { sent: out.reduce((n, o) => n + (o.sent || 0), 0) };
}

export async function sendBatch(env, subs, msg, fetchImpl = fetch, kind = null) {
  const sender = await newSenderKeys();
  const gone = [];
  let sent = 0;
  await Promise.all(subs.map(async (s) => {
    try {
      const st = await sendOne(s, msg, env, sender, fetchImpl, delivery(kind));
      if (st === 404 || st === 410) gone.push(s.endpoint); else if (st >= 200 && st < 300) sent++;
    } catch {}
  }));
  for (const e of gone) await env.DB.prepare("DELETE FROM push_subs WHERE endpoint = ?1").bind(e).run();
  return { sent, removed: gone.length };
}

export async function internalToken(env) {
  const h = await crypto.subtle.digest("SHA-256", enc.encode("mt-push-batch:" + env.VAPID_PRIVATE_JWK));
  return b64u(h);
}

// ---- interclub: what changed between two saves of a match -------------------------------------
const HOLES = 18;
export function gameState(g) {
  let diff = 0, thru = 0;
  for (const h of g.history || []) { if (h === "W") diff++; else if (h === "L") diff--; thru++; }
  const rem = HOLES - thru;
  let res = g.result || null;
  if (!res) { if (Math.abs(diff) > rem) res = diff > 0 ? "won" : "lost"; else if (thru === HOLES) res = diff > 0 ? "won" : diff < 0 ? "lost" : "halved"; }
  const n = Math.abs(diff);
  const margin = res && res !== "halved" && n && ((res === "won") === (diff > 0)) ? (rem > 0 ? ` ${n}&${rem}` : ` ${n} up`) : "";
  const pts = res === "won" ? [1, 0] : res === "lost" ? [0, 1] : res === "halved" ? [0.5, 0.5] : null;
  return { res, margin, pts };
}
const half = (n) => { const w = Math.floor(n + 1e-9), h = n - w > 0.25; return (w || !h ? String(w) : "") + (h ? "½" : ""); };
function matchScore(t) {
  let a = 0, b = 0;
  for (const l of t.legs || []) if (l.status !== "upcoming") for (const g of l.games || []) { const s = gameState(g); if (s.pts) { a += s.pts[0]; b += s.pts[1]; } }
  return { a, b };
}
export function interclubMessage(before, after) {
  if (!after) return null;
  const opp = after.opponent, sc = matchScore(after);
  const score = `Mount Temple ${half(sc.a)} – ${half(sc.b)} ${opp}`;
  const legsB = before?.legs || [];
  const finishedNow = after.legs.some((l, i) => l.status === "finished" && legsB[i]?.status !== "finished") && after.legs.every((l) => l.status === "finished");
  if (finishedNow) {
    const verdict = sc.a > sc.b ? "Mount Temple win" : sc.a < sc.b ? `${opp} win` : "Match halved";
    return { title: `Full time v ${opp}`, body: `${verdict}. ${score}`, url: "#results-ic", tag: `ic-${after.id}` };
  }
  const done = [];
  after.legs.forEach((l, i) => {
    if (l.status === "upcoming") return;
    (l.games || []).forEach((g) => {
      const old = (legsB[i]?.games || []).find((x) => x.id === g.id);
      const now = gameState(g), was = old ? gameState(old) : { res: null };
      if (now.res && (!was.res || legsB[i]?.status === "upcoming")) {
        const who = (g.players || []).filter(Boolean).join(" & ") || "Our pair";
        done.push(`${who} ${now.res === "halved" ? "halved" : now.res}${now.margin}`);
      }
    });
  });
  if (done.length) return { title: `Interclub v ${opp}`, body: `${done.join(". ")}. ${score}`, url: "#results-ic", tag: `ic-${after.id}` };
  const startedNow = after.legs.some((l, i) => l.status === "live" && (!legsB[i] || legsB[i].status === "upcoming"));
  if (startedNow) return { title: `Interclub v ${opp} is under way`, body: "Follow the live scores in the app.", url: "#results-ic", tag: `ic-${after.id}` };
  return null;
}

// ---- HTTP routes: /api/push/... ---------------------------------------------------------------
export async function pushRoutes(request, env, url, { json, sameCode, ctx }) {
  const rest = url.pathname.replace(/^\/api\/push\/?/, "");
  if (request.method === "GET" && rest === "key") {
    return env.VAPID_PUBLIC_KEY ? json(200, { key: env.VAPID_PUBLIC_KEY }) : json(503, { error: "Notifications not set up yet." });
  }
  if (!env.DB || !env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_JWK) return json(503, { error: "Notifications not set up yet." });
  await ensureTables(env);
  const body = request.method === "POST" ? await request.json().catch(() => ({})) : {};

  if (request.method === "POST" && rest === "subscribe") {
    const sub = validSubscription(body.subscription);
    if (!sub) return json(400, { error: "That notification address isn't valid." });
    const topics = topicList(body.topics);
    const section = SECTIONS.includes(body.section) ? body.section : "men";
    const exists = await env.DB.prepare("SELECT 1 AS x FROM push_subs WHERE endpoint = ?1").bind(sub.endpoint).first();
    if (!exists) {
      const n = await env.DB.prepare("SELECT COUNT(*) AS n FROM push_subs").first();
      if ((n?.n || 0) >= MAX_SUBS) return json(503, { error: "Notifications are full right now." });
    }
    const now = Date.now();
    await env.DB.prepare("INSERT INTO push_subs (endpoint, p256dh, auth, topics, section, created, updated) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6) ON CONFLICT(endpoint) DO UPDATE SET p256dh = ?2, auth = ?3, topics = ?4, section = ?5, updated = ?6")
      .bind(sub.endpoint, sub.p256dh, sub.auth, `,${topics.join(",")},`, section, now).run();
    return json(200, { ok: true, topics, section });
  }
  if (request.method === "POST" && rest === "resubscribe") {
    const sub = validSubscription(body.subscription);
    const oldEp = String(body.oldEndpoint || "").slice(0, 1000);
    if (!sub || !oldEp) return json(400, { error: "That notification address isn't valid." });
    const row = await env.DB.prepare("SELECT topics, section FROM push_subs WHERE endpoint = ?1").bind(oldEp).first();
    if (!row) return json(404, { error: "This device isn't signed up yet." });
    const now = Date.now();
    await env.DB.prepare("INSERT INTO push_subs (endpoint, p256dh, auth, topics, section, created, updated) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6) ON CONFLICT(endpoint) DO UPDATE SET p256dh = ?2, auth = ?3, topics = ?4, section = ?5, updated = ?6")
      .bind(sub.endpoint, sub.p256dh, sub.auth, row.topics, row.section, now).run();
    if (oldEp !== sub.endpoint) await env.DB.prepare("DELETE FROM push_subs WHERE endpoint = ?1").bind(oldEp).run();
    return json(200, { ok: true });
  }
  if (request.method === "POST" && rest === "unsubscribe") {
    const ep = String(body.endpoint || "").slice(0, 1000);
    if (ep) await env.DB.prepare("DELETE FROM push_subs WHERE endpoint = ?1").bind(ep).run();
    return json(200, { ok: true });
  }
  if (request.method === "POST" && rest === "test") {
    const ep = String(body.endpoint || "").slice(0, 1000);
    const row = ep && await env.DB.prepare("SELECT endpoint, p256dh, auth FROM push_subs WHERE endpoint = ?1").bind(ep).first();
    if (!row) return json(404, { error: "This device isn't signed up yet." });
    const r = await sendBatch(env, [row], cleanMessage({ title: "Mount Temple Golf Club", body: "Notifications are working on this device. ⛳", url: "#home", tag: "test" }), fetch, "test");
    return json(r.sent ? 200 : 502, r.sent ? { ok: true } : { error: "The push service didn't accept the test. Try turning notifications off and on again." });
  }
  if (request.method === "POST" && rest === "_batch") {
    if (request.headers.get("X-Push-Internal") !== await internalToken(env)) return json(403, { error: "Not allowed." });
    const subs = (Array.isArray(body.subs) ? body.subs : []).slice(0, BATCH).filter((s) => validSubscription({ endpoint: s.endpoint, keys: s }));
    return json(200, await sendBatch(env, subs, cleanMessage(body.msg), fetch, TOPICS.includes(body.kind) ? body.kind : null));
  }
  // Admin only from here.
  if (!env.CAPTAIN_CODE) return json(503, { error: "Admin access not set up yet." });
  if (!sameCode(request.headers.get("X-Captain-Code"), env.CAPTAIN_CODE)) return json(401, { error: "Admin code not recognised." });
  if (request.method === "GET" && rest === "stats") {
    const { results } = await env.DB.prepare("SELECT topics, section FROM push_subs").all();
    const by = Object.fromEntries(TOPICS.map((t) => [t, 0]));
    for (const r of results) for (const t of TOPICS) if (r.topics.includes(`,${t},`)) by[t]++;
    return json(200, { devices: results.length, men: results.filter((r) => r.section === "men").length, ladies: results.filter((r) => r.section === "ladies").length, topics: by });
  }
  if (request.method === "POST" && rest === "notice") {
    const title = String(body.title || "").trim().slice(0, 60), text = String(body.body || "").trim().slice(0, 200);
    if (!text) return json(400, { error: "Write a message first." });
    const section = SECTIONS.includes(body.section) ? body.section : null;
    const r = await notify(env, "notices", { title: title || "Club notice", body: text, url: "#home", tag: "notice-" + Date.now().toString(36) }, { section });
    return json(200, { ok: true, sent: r.sent });
  }
  return json(404, { error: "Unknown address." });
}
