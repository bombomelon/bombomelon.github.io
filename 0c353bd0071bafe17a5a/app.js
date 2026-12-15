// 자산현황 앱 — 암호화된 data.enc.json을 비밀번호로 열어 그린다. 서버에는 평문이 없다.
const $app = document.getElementById("app");
const enc = new TextEncoder();
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const won = n => n.toLocaleString("ko-KR") + "원";
const sgn = n => (n > 0 ? "+" : "") + n.toLocaleString("ko-KR") + "원";
const pct = n => (n > 0 ? "+" : "") + n.toFixed(2) + "%";
const dir = n => (n > 0 ? "up" : n < 0 ? "down" : "flat");
const PAL = ["#6ea8ff", "#38c78b", "#f5b84a", "#b583ff", "#ff7aa8", "#4dd0e1"];

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "html") e.innerHTML = v;
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
}
const svgNS = "http://www.w3.org/2000/svg";
function sv(tag, attrs) { const e = document.createElementNS(svgNS, tag); for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v); return e; }

// ---------- 키 저장 (IndexedDB, 추출 불가 CryptoKey) ----------
function idb() {
  return new Promise((res, rej) => { const r = indexedDB.open("asset-app", 1); r.onupgradeneeded = () => r.result.createObjectStore("kv"); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function kvGet(k) { const db = await idb(); return new Promise((res, rej) => { const q = db.transaction("kv").objectStore("kv").get(k); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); }
async function kvSet(k, v) { const db = await idb(); return new Promise((res, rej) => { const t = db.transaction("kv", "readwrite"); t.objectStore("kv").put(v, k); t.oncomplete = res; t.onerror = () => rej(t.error); }); }
async function kvDel(k) { const db = await idb(); return new Promise(res => { const t = db.transaction("kv", "readwrite"); t.objectStore("kv").delete(k); t.oncomplete = res; }); }

// ---------- 데이터 ----------
async function fetchBlob() {
  const r = await fetch("data.enc.json?t=" + Date.now(), { cache: "no-store" });
  if (!r.ok) throw new Error("data " + r.status);
  return r.json();
}
async function deriveKey(pw, blob) {
  const base = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: b64(blob.salt), iterations: blob.iter }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
}
async function decrypt(key, blob) {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(blob.iv) }, key, b64(blob.ct));
  return JSON.parse(new TextDecoder().decode(pt));
}

// ---------- 화면 조각 ----------
function pieBlock(b) {
  const sum = b.parts.reduce((a, p) => a + p.value, 0);
  const R = 70, W = 26, C = 2 * Math.PI * R;
  const svg = sv("svg", { viewBox: "0 0 200 200", role: "img", "aria-label": b.label });
  svg.append(sv("circle", { cx: 100, cy: 100, r: R, fill: "none", stroke: "#1b2030", "stroke-width": W }));
  let off = 0;
  b.parts.forEach((p, i) => {
    const len = (p.value / sum) * C;
    svg.append(sv("circle", { cx: 100, cy: 100, r: R, fill: "none", stroke: PAL[i % PAL.length], "stroke-width": W, "stroke-dasharray": Math.max(len - 1.5, 0.5) + " " + C, "stroke-dashoffset": -off, transform: "rotate(-90 100 100)" }));
    off += len;
  });
  const t1 = sv("text", { x: 100, y: 94, "text-anchor": "middle", fill: "#9aa3b5", "font-size": 11 }); t1.textContent = b.label;
  const t2 = sv("text", { x: 100, y: 114, "text-anchor": "middle", fill: "#e8ebf2", "font-size": 14, "font-weight": 700 }); t2.textContent = b.total;
  svg.append(t1, t2);
  const legend = el("div", { class: "legend" }, b.parts.map((p, i) => el("div", { class: "li" },
    el("span", { class: "dot", style: "background:" + PAL[i % PAL.length] }),
    el("span", { class: "nm" }, p.label),
    el("span", { class: "vl num" }, p.display),
    el("span", { class: "pc num" }, (p.value / sum * 100).toFixed(2) + "%"))));
  return el("div", { class: "card pie" }, svg, legend);
}

function rowsBlock(b) {
  return el("div", { class: "card" }, b.rows.map(r => el("div", { class: "rrow" },
    el("div", { class: "t" }, r.title),
    el("div", { class: "m num" }, r.meta || ""),
    el("div", { class: "d" }, r.detail || ""),
    r.status ? el("div", { class: "s" }, el("span", { class: "pill " + (r.status.tone || "neutral") }, r.status.label)) : null)));
}

function tableBlock(b) {
  const al = b.align || [];
  const t = el("table", {},
    el("thead", {}, el("tr", {}, b.columns.map((c, i) => el("th", { class: al[i] === "end" ? "end" : "" }, c)))),
    el("tbody", {}, b.rows.map(r => el("tr", {}, r.map((c, i) => el("td", { class: (al[i] === "end" ? "end " : "") + "num" }, c))))));
  return el("div", { class: "card tbl", style: "padding:6px 8px" }, el("div", { class: "tw" }, t));
}

function lineBlock(b) {
  const W = 340, H = 210, L = 38, Rr = 10, T = 14, B = 26;
  const pts = b.points, n = pts.length;
  const lo = b.floor ?? Math.min(...pts.map(p => p.value)), hi = b.ceiling ?? Math.max(...pts.map(p => p.value));
  const x = i => L + (n === 1 ? 0 : i * (W - L - Rr) / (n - 1));
  const y = v => T + (1 - (v - lo) / (hi - lo)) * (H - T - B);
  const svg = sv("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "총자산 추이" });
  const defs = sv("defs"); const g = sv("linearGradient", { id: "lg", x1: 0, y1: 0, x2: 0, y2: 1 });
  g.append(sv("stop", { offset: "0%", "stop-color": "#6ea8ff", "stop-opacity": ".35" }), sv("stop", { offset: "100%", "stop-color": "#6ea8ff", "stop-opacity": "0" }));
  defs.append(g); svg.append(defs);
  const steps = 4;
  for (let k = 0; k <= steps; k++) {
    const v = lo + (hi - lo) * k / steps, yy = y(v);
    svg.append(sv("line", { x1: L, x2: W - Rr, y1: yy, y2: yy, stroke: "#232938", "stroke-width": 1 }));
    const t = sv("text", { x: L - 6, y: yy + 3.5, "text-anchor": "end", fill: "#6c7589", "font-size": 10 }); t.textContent = Math.round(v); svg.append(t);
  }
  const d = pts.map((p, i) => (i ? "L" : "M") + x(i).toFixed(1) + " " + y(p.value).toFixed(1)).join(" ");
  svg.append(sv("path", { d: d + " L" + x(n - 1) + " " + (H - B) + " L" + x(0) + " " + (H - B) + " Z", fill: "url(#lg)" }));
  svg.append(sv("path", { d, fill: "none", stroke: "#6ea8ff", "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
  let lastX = -99; pts.forEach((p, i) => { if (p.label && (i === n - 1 || x(i) - lastX > 40) && (i === n - 1 ? x(i) - lastX > 28 || lastX < 0 : true)) { lastX = x(i); const t = sv("text", { x: x(i), y: H - 8, "text-anchor": i === 0 ? "start" : i === n - 1 ? "end" : "middle", fill: "#6c7589", "font-size": 10 }); t.textContent = p.label; svg.append(t); } });
  const last = sv("circle", { cx: x(n - 1), cy: y(pts[n - 1].value), r: 3.5, fill: "#6ea8ff" }); svg.append(last);
  const cur = sv("line", { y1: T, y2: H - B, stroke: "#9aa3b5", "stroke-width": 1, "stroke-dasharray": "3 3", visibility: "hidden" }); svg.append(cur);
  const tip = el("div", { class: "tip num" });
  const wrap = el("div", { class: "chart" }, svg, tip);
  const days = b.days && b.days.length === n ? b.days : pts.map(p => p.label);
  const move = ev => {
    const r = svg.getBoundingClientRect();
    const px = (ev.clientX - r.left) / r.width * W;
    const i = Math.max(0, Math.min(n - 1, Math.round((px - L) / ((W - L - Rr) / (n - 1)))));
    cur.setAttribute("x1", x(i)); cur.setAttribute("x2", x(i)); cur.setAttribute("visibility", "visible");
    tip.style.display = "block"; tip.textContent = (days[i] || "") + "  " + pts[i].value.toFixed(2) + " " + (b.unit || "");
  };
  svg.addEventListener("pointerdown", move); svg.addEventListener("pointermove", ev => { if (ev.buttons || ev.pointerType === "touch") move(ev); });
  return el("div", { class: "card", style: "padding:12px 10px 8px" }, b.unit ? el("div", { class: "unit" }, "단위 " + b.unit) : null, wrap);
}

function heroBlock(D) {
  const h = D.hero;
  return el("div", { class: "card hero" },
    el("div", { class: "lab" }, h.label),
    el("div", { class: "big num" }, won(h.total)),
    el("div", { class: "chips num" },
      el("span", {}, "총손익 ", el("b", { class: dir(h.pnl) }, sgn(h.pnl) + " (" + pct(h.pnlPct) + ")")),
      el("span", {}, "전일 대비 ", el("b", { class: dir(h.delta) }, sgn(h.delta) + " (" + pct(h.deltaPct) + ")"))),
    el("div", { class: "cap" }, h.caption));
}

function sheet(h) {
  const x = h.extra, cost = h.val - h.pnl;
  const kv = [["계좌", h.acct]];
  if (x) kv.push(["티커", x.ticker], ["통화", x.ccy], ["수량", x.qty.toLocaleString("ko-KR") + "주"], ["평균단가", x.avg]);
  kv.push(["종가", h.px]);
  if (x && x.buyfx) kv.push(["매입환율", x.buyfx]);
  kv.push(["원가", won(cost)], ["평가금액", won(h.val)], ["평가손익", el("span", { class: dir(h.pnl) }, sgn(h.pnl))], ["수익률", el("span", { class: dir(h.pnl) }, pct(h.ret))], ["비중", h.w.toFixed(2) + "%"], ["비중 변화", h.dw]);
  if (h.flag) kv.push(["상태", el("span", { class: "pill " + (h.flag === "경고" ? "warning" : "danger") }, h.flag)]);
  const close = () => bg.remove();
  const bg = el("div", { class: "sheet-bg", onclick: close },
    el("div", { class: "sheet", onclick: e => e.stopPropagation() },
      el("div", { class: "sh" }, el("b", {}, h.name), el("button", { class: "ib", "aria-label": "닫기", onclick: close }, "×")),
      el("div", { class: "kv num" }, kv.flatMap(([k, v]) => [el("div", {}, k), el("div", {}, v)]))));
  document.body.append(bg);
}

function holdingsBlock(D) {
  let sort = "w";
  const box = el("div", {});
  const seg = el("div", { class: "seg" });
  const list = el("div", { class: "card hl" });
  const draw = () => {
    seg.replaceChildren(...[["w", "비중순"], ["ret", "수익률순"]].map(([k, t]) => el("button", { class: sort === k ? "on" : "", onclick: () => { sort = k; draw(); } }, t)));
    const arr = [...D.holdings].sort((a, b) => sort === "w" ? b.w - a.w : b.ret - a.ret);
    list.replaceChildren(...arr.map(h => el("div", { class: "hrow", onclick: () => sheet(h) },
      el("div", { class: "l" },
        el("div", { class: "nm" }, h.name, h.flag ? el("span", { class: "pill " + (h.flag === "경고" ? "warning" : "danger") }, h.flag) : null),
        el("div", { class: "meta" }, h.acct + " · 비중 " + h.w.toFixed(2) + "% · 종가 " + h.px)),
      el("div", { class: "r num" }, el("div", { class: "v" }, won(h.val)), el("div", { class: "p " + dir(h.pnl) }, sgn(h.pnl) + " (" + pct(h.ret) + ")")))));
  };
  draw();
  return { seg, list };
}

function blockNode(b, D, sec) {
  if (b.type === "hero") return heroBlock(D);
  if (b.type === "pie") return pieBlock(b);
  if (b.type === "rows") return rowsBlock(b);
  if (b.type === "table") return tableBlock(b);
  if (b.type === "line") return lineBlock(b);
  if (b.type === "holdings") { const { seg, list } = holdingsBlock(D); sec.seg = seg; return list; }
  return null;
}

function render(D, onRefresh, onLock) {
  const root = el("div", {});
  root.append(el("header", { class: "top" },
    el("div", {}, el("h1", {}, D.title || "자산현황"), el("div", { class: "sub num" }, D.summary || "")),
    el("div", { class: "btns" }, el("button", { class: "ib", "aria-label": "새로고침", onclick: onRefresh }, "↻"), el("button", { class: "ib", "aria-label": "잠금", onclick: onLock }, "🔒"))));
  const top = D.sections.filter(s => !s.group);
  for (const s of top) {
    const kids = D.sections.filter(c => c.group === s.heading);
    const mk = sec => { const nodes = sec.blocks.map((b, i) => el("div", { class: i ? "tbl" : "" }, blockNode(b, D, sec))); return nodes; };
    if (s.collapsible) {
      const d = el("details", s.defaultOpen === false ? {} : { open: true }, el("summary", {}, el("h2", {}, s.heading)));
      for (const c of kids) d.append(el("div", { class: "sub" }, el("h3", {}, c.heading), ...mk(c)));
      root.append(d);
    } else {
      const holder = { seg: null };
      const nodes2 = s.blocks.map((b, i) => el("div", { class: i ? "tbl" : "" }, blockNode(b, D, holder)));
      root.append(el("section", {}, el("div", { class: "shead" }, el("h2", {}, s.heading), holder.seg), ...nodes2));
    }
  }
  return root;
}

// ---------- 흐름 ----------
let key = null, lastLoad = 0;
async function showData(blob) {
  const D = await decrypt(key, blob);
  lastLoad = Date.now();
  $app.replaceChildren(render(D, refresh, lock));
}
async function refresh() {
  try { const blob = await fetchBlob(); await showData(blob); }
  catch (e) { if (e && e.name === "OperationError") { await lock(); } else toast("불러오기 실패"); }
}
function toast(t) { const n = el("div", { style: "position:fixed;left:50%;bottom:30px;transform:translateX(-50%);background:#1b2030;border:1px solid #232938;padding:8px 14px;border-radius:999px;font-size:13px;z-index:30" }, t); document.body.append(n); setTimeout(() => n.remove(), 2200); }
async function lock() { await kvDel("key"); key = null; showLock(); }
function showLock(msg) {
  const inp = el("input", { type: "password", placeholder: "비밀번호", autocomplete: "current-password", autofocus: true, "aria-label": "비밀번호" });
  const rem = el("input", { type: "checkbox", checked: true });
  const err = el("div", { class: "err" }, msg || "");
  const btn = el("button", { class: "go", type: "submit" }, "열기");
  const form = el("form", {}, inp, el("label", {}, rem, "이 기기에서 기억"), err, btn);
  form.addEventListener("submit", async ev => {
    ev.preventDefault(); if (!inp.value) return;
    btn.disabled = true; err.textContent = "";
    try {
      const blob = await fetchBlob();
      const k = await deriveKey(inp.value, blob);
      const D = await decrypt(k, blob);
      key = k; if (rem.checked) await kvSet("key", k);
      lastLoad = Date.now();
      $app.replaceChildren(render(D, refresh, lock));
    } catch (e) { err.textContent = e && e.name === "OperationError" ? "비밀번호가 맞지 않아요" : "불러오기 실패"; btn.disabled = false; inp.select(); }
  });
  $app.replaceChildren(el("div", { class: "lock" }, el("img", { src: "icons/icon-192.png", alt: "" }), el("h1", {}, "자산현황"), form));
}
async function boot() {
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
  try { key = (await kvGet("key")) || null; } catch { key = null; }
  if (!key) return showLock();
  try { await showData(await fetchBlob()); } catch (e) { if (e && e.name === "OperationError") { await kvDel("key"); key = null; showLock(); } else { $app.replaceChildren(el("div", { class: "lock" }, el("div", { class: "err" }, "불러오기 실패"), el("button", { class: "ib", style: "width:auto;padding:0 16px", onclick: boot }, "다시 시도"))); } }
}
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible" && key && Date.now() - lastLoad > 5 * 60 * 1000) refresh(); });
boot();
