// Minimal service worker: makes the app installable. Pages are never cached (login pages must stay fresh and private).
const STATIC = "il-static-v1";
self.addEventListener("install", e => { e.waitUntil(caches.open(STATIC).then(c => c.addAll(["/static/style.css", "/static/typing.js"]))); self.skipWaiting(); });
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method === "GET" && u.pathname.startsWith("/static/"))
    e.respondWith(fetch(e.request).catch(() => caches.match(e.request)));
});
