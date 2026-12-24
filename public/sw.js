// Mount Temple app: lets the app open without signal. The page itself is always fetched fresh when online;
// results (/api/) and weather are never stored here, so members only ever see current data or the "last published" copy.
const CACHE = "mt-shell-v5";
const SHELL = ["/", "/manifest.webmanifest", "/icon-192.png", "/icon-512.png", "/icon-maskable-512.png", "/apple-touch-icon.png", "/badge-96.png", "/favicon-32.png"];
self.addEventListener("install", (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL))); self.skipWaiting(); });
self.addEventListener("activate", (e) => { e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k))))); self.clients.claim(); });
self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin || u.pathname.startsWith("/api/")) return;
  e.respondWith(fetch(e.request).then((r) => { if (r.ok && SHELL.includes(u.pathname)) { const copy = r.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); } return r; })
    .catch(() => caches.match(e.request).then((m) => m || caches.match("/"))));
});

// Push notifications: show the message, and open the app at the right page when it's tapped.
self.addEventListener("push", (e) => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch { d = { body: e.data ? e.data.text() : "" }; }
  e.waitUntil(self.registration.showNotification(d.title || "Mount Temple Golf Club", {
    body: d.body || "", icon: "/icon-192.png", badge: "/badge-96.png", timestamp: Date.now(), tag: d.tag || undefined, renotify: !!d.tag, data: { url: "/" + (d.url || "#home") },
  }));
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const url = new URL(e.notification.data?.url || "/", self.location.origin).href;
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((ws) => {
    const w = ws.find((c) => new URL(c.url).origin === self.location.origin);
    if (w) return w.focus().then((c) => (c && c.navigate ? c.navigate(url) : c)).catch(() => self.clients.openWindow(url));
    return self.clients.openWindow(url);
  }));
});

// The push service can replace a phone's notification address (it happens on Android now and then).
// Subscribe again and tell the server, so the member keeps getting notifications with the same choices.
self.addEventListener("pushsubscriptionchange", (e) => {
  e.waitUntil((async () => {
    const old = e.oldSubscription;
    let sub = e.newSubscription;
    if (!sub) {
      const key = old && old.options && old.options.applicationServerKey;
      const k = key || await fetch("/api/push/key").then((r) => r.json()).then((j) => { const s = atob(j.key.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((j.key.length + 3) % 4)); return Uint8Array.from(s, (c) => c.charCodeAt(0)); });
      sub = await self.registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: k });
    }
    if (old && old.endpoint) await fetch("/api/push/resubscribe", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ oldEndpoint: old.endpoint, subscription: sub.toJSON() }) });
  })().catch(() => {}));
});
