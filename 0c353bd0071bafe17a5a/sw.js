const V = "asset-app-v2";
const SHELL = ["./", "index.html", "style.css", "app.js", "manifest.webmanifest", "icons/icon-192.png", "icons/icon-512.png"];
self.addEventListener("install", e => { e.waitUntil(caches.open(V).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener("activate", e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin) return;
  // 데이터(암호문)와 화면 파일은 네트워크 우선, 오프라인이면 마지막 사본
  e.respondWith(fetch(e.request).then(r => { if (r.ok) { const cp = r.clone(); caches.open(V).then(c => c.put(u.pathname.endsWith("data.enc.json") ? "data.enc.json" : e.request, cp)); } return r; })
    .catch(() => caches.match(u.pathname.endsWith("data.enc.json") ? "data.enc.json" : e.request, { ignoreSearch: true })));
});
