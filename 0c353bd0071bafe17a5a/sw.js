// 배포 버전: 새 버전을 올릴 때 이 숫자와 index.html의 style.css?v=N, app.js?v=N을 함께 올린다.
const VER = 32;
const V = "asset-app-v" + VER;
const SHELL = ["./", "index.html", "style.css?v=" + VER, "app.js?v=" + VER, "manifest.webmanifest", "icons/icon-192.png", "icons/icon-512.png"];
self.addEventListener("install", e => { e.waitUntil(caches.open(V).then(c => c.addAll(SHELL.map(u => new Request(u, { cache: "reload" })))).then(() => self.skipWaiting())); });
self.addEventListener("activate", e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin) return;
  const key = u.pathname.endsWith("data.enc.json") ? "data.enc.json" : e.request;
  // 네트워크 우선: 브라우저 HTTP 캐시(GitHub Pages max-age=600)를 건너뛰고 서버에 재검증
  e.respondWith(fetch(e.request, { cache: "no-cache" }).then(r => { if (r.ok) { const cp = r.clone(); caches.open(V).then(c => c.put(key, cp)); } return r; })
    .catch(() => caches.match(key, { ignoreSearch: true }).then(m => m || (e.request.mode === "navigate" ? caches.match("index.html", { ignoreSearch: true }) : undefined))));
});
