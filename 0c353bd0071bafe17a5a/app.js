// 자산현황 앱 — 암호화된 data.enc.json을 비밀번호로 열어 실시간 현재가·차트를 표시한다. 서버에는 평문이 없다.
const $app = document.getElementById("app");
const enc = new TextEncoder();
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const won = n => Math.round(n).toLocaleString("ko-KR") + "원";
const sgn = n => (n > 0 ? "+" : "") + Math.round(n).toLocaleString("ko-KR") + "원";
const usd = n => "$" + Number(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const sgnUsd = n => (n > 0 ? "+" : n < 0 ? "-" : "") + "$" + Math.abs(n).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const pct = n => (n > 0 ? "+" : "") + Number(n).toFixed(2) + "%";
const absPct = n => Math.abs(Number(n)).toFixed(2) + "%";
const dir = n => (n > 0 ? "up" : n < 0 ? "down" : "flat");

function shortWon(n) {
  const neg = n < 0;
  const a = Math.abs(Math.round(n));
  const eok = Math.floor(a / 1e8);
  const man = Math.round((a % 1e8) / 1e4);
  let s = "";
  if (eok > 0) s = eok + "억" + (man > 0 ? " " + man.toLocaleString("ko-KR") + "만원" : "원");
  else if (a >= 1e4) s = Math.round(a / 1e4).toLocaleString("ko-KR") + "만원";
  else s = a.toLocaleString("ko-KR") + "원";
  return (neg ? "-" : "") + s;
}
function shortEok(n) {
  return (n / 1e8).toFixed(2).replace(/.?0+$/, "") + "억";
}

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
function sv(tag, attrs) { const e = document.createElementNS(svgNS, tag); for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v)); return e; }

// ---------- 키 저장 (IndexedDB, 추출 불가 CryptoKey) ----------
function idb() {
  return new Promise((res, rej) => { const r = indexedDB.open("asset-app", 1); r.onupgradeneeded = () => r.result.createObjectStore("kv"); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function kvGet(k) { const db = await idb(); return new Promise((res, rej) => { const q = db.transaction("kv").objectStore("kv").get(k); q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error); }); }
async function kvSet(k, v) { const db = await idb(); return new Promise((res, rej) => { const t = db.transaction("kv", "readwrite"); t.objectStore("kv").put(v, k); t.oncomplete = res; t.onerror = () => rej(t.error); }); }
async function kvDel(k) { const db = await idb(); return new Promise(res => { const t = db.transaction("kv", "readwrite"); t.objectStore("kv").delete(k); t.oncomplete = res; }); }

// ---------- 암호문 로드 & 복호화 ----------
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

// ---------- 시간/숫자 유틸 ----------
function kstParts(ms) {
  const d = new Date(ms + 9 * 3600 * 1000);
  return { y: d.getUTCFullYear(), m: d.getUTCMonth() + 1, d: d.getUTCDate(), h: d.getUTCHours(), min: d.getUTCMinutes(), dow: d.getUTCDay() };
}
const pad2 = n => String(n).padStart(2, "0");
function kstDayKey(ms) { const p = kstParts(ms); return p.y * 10000 + p.m * 100 + p.d; }
function fmtKstHM(ms) { const p = kstParts(ms); return pad2(p.h) + ":" + pad2(p.min); }
function fmtKstStamp(ms) { const p = kstParts(ms); return p.m + ". " + p.d + ". " + pad2(p.h) + ":" + pad2(p.min) + " KST"; }
function fmtKstISO(ms) { const p = kstParts(ms); return p.y + "-" + pad2(p.m) + "-" + pad2(p.d); }
function fmtKstMD(ms) { const p = kstParts(ms); return p.m + "/" + p.d; }
function fmtKstYMD(ms) { const p = kstParts(ms); return String(p.y).slice(2) + "/" + pad2(p.m) + "/" + pad2(p.d); }
function parseNum(v) {
  if (v == null) return null;
  if (typeof v === "number") return Number.isFinite(v) ? v : null;
  const n = parseFloat(String(v).replace(/[^0-9eE.+-]/g, ""));
  return Number.isFinite(n) ? n : null;
}
function isKrxOpenNow() {
  const p = kstParts(Date.now());
  if (p.dow === 0 || p.dow === 6) return false;
  const mins = p.h * 60 + p.min;
  return mins >= 9 * 60 && mins <= 15 * 60 + 30;
}

// ---------- 실시간 시세 및 차트 엔진 (CORS 검증 완료: CNBC 직통 + ER-API 폴백 + 암호화 스냅샷 폴백) ----------
async function fetchJsonTimeout(url, ms = 7500) {
  const ac = new AbortController();
  const tid = setTimeout(() => ac.abort(), ms);
  try {
    const r = await fetch(url, { signal: ac.signal, cache: "no-store" });
    if (!r.ok) throw new Error("HTTP " + r.status);
    return await r.json();
  } finally {
    clearTimeout(tid);
  }
}

function initLiveState(D) {
  const snap = D.liveSnapshot || {};
  const quotes = {};
  if (snap.tickers) {
    for (const [tk, tv] of Object.entries(snap.tickers)) {
      quotes[tk] = {
        ticker: tk,
        ccy: tv.ccy,
        exchange: tv.exchange || (tv.ccy === "USD" ? "NASDAQ" : "KRX"),
        livePrice: tv.livePrice,
        regClose: tv.regClose,
        refClose: tv.refClose,
        dayChg: tv.dayChg || 0,
        dayChgPct: tv.dayChgPct || 0,
        marketLabel: tv.marketLabel || "장마감",
        statusDetail: tv.statusDetail || tv.marketLabel || "장마감",
        source: "snapshot",
      };
    }
  }
  let snapLabel = "";
  if (snap.fetchedAtKST) {
    const m = /(d{2})-(d{2})s+(d{2}:d{2})/.exec(snap.fetchedAtKST);
    snapLabel = m ? Number(m[1]) + ". " + Number(m[2]) + ". " + m[3] + " KST" : snap.fetchedAtKST;
  }
  return {
    fx: snap.fx?.rate || 1334.7,
    fxSource: snap.fx?.source || "snapshot",
    quotes,
    charts: {},
    status: "snapshot",
    updatedLabel: snapLabel,
    liveCount: 0,
  };
}

// ---------- 국내주식 NXT(넥스트레이드) 확장: Cloudflare Worker 중계 → 네이버 시세·분봉 ----------
const KR_PROXY = "https://kr-nxt-proxy.henry841202.workers.dev";
// 국내 KRX 코드: 숫자 6자리 + 영숫자 6자리 ETF(숫자 1개 이상, 예: 0183J0·0162Z0)
const krProxyOk = tk => /^(?=.*\d)[0-9A-Z]{6}$/.test(String(tk || "").trim().toUpperCase());
function krLocalMs(s) {
  s = String(s);
  return Date.UTC(+s.slice(0, 4), +s.slice(4, 6) - 1, +s.slice(6, 8), +s.slice(8, 10) - 9, +s.slice(10, 12), +(s.slice(12, 14) || 0));
}
const krHmOf = s => (+String(s).slice(8, 10)) * 60 + (+String(s).slice(10, 12));
function krRangeParam(ms) { const p = kstParts(ms); return "" + p.y + pad2(p.m) + pad2(p.d) + pad2(p.h) + pad2(p.min); }
const krNxtCache = new Map();
// 종목별 basic + 최근 7일 분봉(최신 거래일 1일치만 사용). 실패하면 null.
function fetchKrNxt(tk) {
  if (!krProxyOk(tk)) return Promise.resolve(null);
  const hit = krNxtCache.get(tk);
  if (hit && Date.now() - hit.at < 45 * 1000) return hit.p;
  const p = (async () => {
    const now = Date.now();
    const start = krRangeParam(now - 7 * 86400000).slice(0, 8) + "0800";
    const end = krRangeParam(now).slice(0, 8) + "2000";
    const [basic, minute] = await Promise.all([
      fetchJsonTimeout(KR_PROXY + "/basic?code=" + tk, 8000).catch(() => null),
      fetchJsonTimeout(KR_PROXY + "/minute?code=" + tk + "&start=" + start + "&end=" + end, 9000).catch(() => null),
    ]);
    if (!basic || basic.error || !basic.closePrice) return null;
    let rows = Array.isArray(minute) ? minute : [];
    rows = rows.filter(r => r && /^\d{14}$/.test(String(r.localDateTime)) && parseNum(r.currentPrice) > 0)
      .map(r => ({ dt: String(r.localDateTime), day: String(r.localDateTime).slice(0, 8), hm: krHmOf(r.localDateTime), t: krLocalMs(r.localDateTime), o: parseNum(r.openPrice), h: parseNum(r.highPrice), l: parseNum(r.lowPrice), c: parseNum(r.currentPrice) }))
      .filter(r => r.hm >= 8 * 60 && r.hm <= 20 * 60);
    // 최신 거래일 1일치만 사용 (전일 분봉 혼입 방지)
    const lastDay = rows.length ? rows.reduce((a, r) => r.day > a ? r.day : a, rows[0].day) : null;
    const bars = lastDay ? rows.filter(r => r.day === lastDay).sort((a, b) => a.hm - b.hm) : [];
    const over = basic.overMarketPriceInfo && typeof basic.overMarketPriceInfo === "object" ? basic.overMarketPriceInfo : null;
    // NXT 거래 종목: overMarketPriceInfo가 있거나, 09:00 이전 분봉, 또는 15:40 이후 분봉
    // (ETF는 15:30 종가·15:40 시간외 종가 분봉만 있어 15:40 초과 분봉으로 구분)
    const nxt = !!over || bars.some(r => r.hm < 9 * 60) || bars.some(r => r.hm > 15 * 60 + 40);
    return { basic, over, bars, day: lastDay, nxt };
  })();
  krNxtCache.set(tk, { at: Date.now(), p });
  p.then(v => { if (!v) krNxtCache.delete(tk); }).catch(() => krNxtCache.delete(tk));
  return p;
}
function krSessionNow() {
  const p = kstParts(Date.now());
  if (p.dow === 0 || p.dow === 6) return "closed";
  const m = p.h * 60 + p.min;
  if (m >= 9 * 60 && m < 15 * 60 + 30) return "regular";
  if (m >= 15 * 60 + 30 && m < 20 * 60) return "after";
  if (m >= 8 * 60 && m < 9 * 60) return "pre";
  return "closed";
}
const krHmNow = () => { const p = kstParts(Date.now()); return p.h * 60 + p.min; };
const krTodayStr = () => { const p = kstParts(Date.now()); return "" + p.y + pad2(p.m) + pad2(p.d); };
function krNxtStatus(info) {
  const sess = krSessionNow();
  if (!info.nxt) {
    if (sess === "regular") return "정규장 진행 중";
    return "정규장 마감";
  }
  if (sess === "regular") return "정규장 진행 중";
  if (sess === "pre") {
    const preOpen = info.over?.tradingSessionType === "PRE_MARKET" && info.over?.overMarketStatus === "OPEN" && krHmNow() <= 8 * 60 + 50;
    return preOpen ? "프리마켓 진행 중 (NXT)" : "프리마켓 (NXT)";
  }
  if (sess === "after" && info.over?.overMarketStatus !== "CLOSE") return "애프터마켓 진행 중 (NXT)";
  return "애프터마켓 마감 (NXT)";
}
// 국내 시세: NXT 애프터마켓 가격이 있으면 그 가격, 등락은 전일 종가 대비
function krQuoteFromNxt(tk, info, prev) {
  const b = info.basic, over = info.over;
  const useOver = !!over && parseNum(over.overPrice) > 0 && (over.tradingSessionType !== "PRE_MARKET" || krSessionNow() === "pre");
  const px = Math.round(useOver ? parseNum(over.overPrice) : parseNum(b.closePrice));
  const chgRaw = useOver ? parseNum(over.compareToPreviousClosePrice) : parseNum(b.compareToPreviousClosePrice);
  const pctRaw = useOver ? parseNum(over.fluctuationsRatio) : parseNum(b.fluctuationsRatio);
  let ref = chgRaw != null ? px - chgRaw : (prev?.refClose || px);
  ref = Math.round(ref);
  const dayChg = Math.round(px - ref);
  const dayChgPct = pctRaw != null ? Number(pctRaw.toFixed(2)) : (ref ? Number(((dayChg / ref) * 100).toFixed(2)) : 0);
  const regBars = info.bars.filter(r => r.hm >= 9 * 60 && r.hm <= 15 * 60 + 30);
  const regClose = regBars.length ? Math.round(regBars[regBars.length - 1].c) : (useOver ? Math.round(parseNum(b.closePrice)) : px);
  const status = krNxtStatus(info);
  return {
    ticker: tk, ccy: "KRW", exchange: b.stockExchangeName || "KRX",
    livePrice: px, regClose, refClose: ref, dayChg, dayChgPct,
    marketLabel: status.replace(" 진행 중", "").replace(" 마감", " 마감"),
    statusDetail: status,
    krNxt: info.nxt, krAfter: useOver, source: "naver",
  };
}
// 프리마켓(08:00~09:00) 당일 분봉이 아직 없을 때: /basic 프리마켓 실시간 가격으로 당일 시작점만 만든다 (전일 차트와 섞지 않음)
function krPreSnapshotBars(info) {
  const o = info.over;
  const px = parseNum(o?.overPrice);
  if (!(px > 0) || o?.tradingSessionType !== "PRE_MARKET") return null;
  const day = krTodayStr();
  const traded = String(o.localTradedAt || "").slice(0, 10).replace(/-/g, "");
  if (traded && traded !== day) return null;
  let hm = Math.min(Math.max(krHmNow(), 8 * 60), 9 * 60);
  const op = parseNum(o.openPrice) > 0 ? parseNum(o.openPrice) : px;
  const mk = (m, oo, c) => {
    const dt = day + pad2(Math.floor(m / 60)) + pad2(m % 60) + "00";
    return { dt, day, hm: m, t: krLocalMs(dt), o: oo, h: Math.max(oo, c), l: Math.min(oo, c), c };
  };
  const bars = [mk(8 * 60, op, op)];
  if (hm > 8 * 60) bars.push(mk(hm, px, px));
  return bars;
}
function buildKrNxtChart(info, quote) {
  if (!info) return null;
  const nxt = info.nxt;
  let bars = nxt ? info.bars : info.bars.filter(r => r.hm >= 9 * 60 && r.hm <= 15 * 60 + 30);
  let preOnly = false;
  const today = krTodayStr();
  if (nxt && krSessionNow() === "pre" && info.day !== today) {
    // 프리마켓 진행 중인데 당일 분봉이 아직 없음 → 전일 분봉 대신 당일 프리마켓 가격 시작점
    const snap = krPreSnapshotBars(info);
    if (!snap) return null;
    bars = snap; preOnly = true;
  }
  if (bars.length === 1 && preOnly) bars = [bars[0], { ...bars[0] }];
  if (nxt && krSessionNow() === "pre" && info.day === today && bars.length === 1) bars = [bars[0], { ...bars[0] }];
  if (bars.length < 2) return null;
  const pre = nxt; // NXT 종목 1일 차트는 항상 08:00부터 표시
  let hi = Math.max(...bars.map(r => r.h ?? r.c)), lo = Math.min(...bars.map(r => r.l ?? r.c));
  let op = bars[0].o ?? bars[0].c;
  let last = bars[bars.length - 1].c;
  if (preOnly) {
    const o = info.over;
    if (parseNum(o.highPrice) > 0) hi = Math.max(hi, parseNum(o.highPrice));
    if (parseNum(o.lowPrice) > 0) lo = Math.min(lo, parseNum(o.lowPrice));
  }
  // 프리마켓 중 실시간 가격을 마지막 점에 반영
  if (nxt && !preOnly && krSessionNow() === "pre" && info.day === today && quote?.krAfter && quote.livePrice > 0) {
    const hm = Math.min(krHmNow(), 9 * 60);
    const lb = bars[bars.length - 1];
    if (hm > lb.hm) {
      const dt = today + pad2(Math.floor(hm / 60)) + pad2(hm % 60) + "00";
      bars = [...bars, { dt, day: today, hm, t: krLocalMs(dt), o: quote.livePrice, h: quote.livePrice, l: quote.livePrice, c: quote.livePrice }];
    }
    last = quote.livePrice; hi = Math.max(hi, last); lo = Math.min(lo, last);
  }
  const base = quote?.refClose ?? bars[0].c;
  const sampled = downsampleBars(bars, nxt ? 96 : 64);
  const statusTxt = quote?.statusDetail || krNxtStatus(info);
  let status = statusTxt + " · " + won(last) + " (시가 " + won(op) + ")";
  if (preOnly) status += " · 프리마켓 분봉 수집 전";
  if (nxt && quote?.krAfter && quote.regClose && ["after", "closed"].includes(krSessionNow())) status += " · 정규장 마감 " + won(quote.regClose);
  return {
    labels: sampled.map(r => fmtKstHM(r.t)), values: sampled.map(r => Math.round(r.c)),
    ts: sampled.map(r => r.t), tt: sampled.map(r => r.dt),
    high: Math.round(hi), low: Math.round(lo), open: Math.round(op), last: Math.round(last), ref: Math.round(base),
    chg: Math.round(last - base), chgPct: base ? Number((((last - base) / base) * 100).toFixed(2)) : 0,
    status, hours: nxt ? "프리마켓 08:00–08:50 · 정규장 09:00–15:30 · 애프터마켓 15:30–20:00 (한국시간)" : "정규장 09:00–15:30 (한국시간)",
    splitIdx: -1, splitLabels: null, live: true, krNxt: nxt, krPre: pre, krPreOnly: preOnly, krDay: preOnly ? today : info.day,
  };
}

async function fetchLiveQuotes(D, live, onPartial) {
  const usTickers = [...new Set(D.holdings.filter(h => h.extra?.ccy === "USD").map(h => h.extra.ticker))];
  const krTickers = [...new Set(D.holdings.filter(h => h.extra?.ccy === "KRW").map(h => h.extra.ticker))];
  let liveHits = 0;

  const usPromise = (async () => {
    if (!usTickers.length) return;
    const syms = [...usTickers, "KRW="].join("|");
    const url = "https://quote.cnbc.com/quote-html-webservice/restQuote/symbolType/symbol?symbols=" + encodeURIComponent(syms) + "&requestMethod=itv&noform=1&partnerId=2&fund=1&exthrs=1&output=json&events=1";
    try {
      const j = await fetchJsonTimeout(url, 8000);
      const list = j?.FormattedQuoteResult?.FormattedQuote || [];
      const arr = Array.isArray(list) ? list : [list];
      for (const q of arr) {
        if (!q || !q.symbol) continue;
        if (q.symbol === "KRW=") {
          const fxv = parseNum(q.last);
          if (fxv && fxv > 800 && fxv < 2500) { live.fx = fxv; live.fxSource = "CNBC FX"; liveHits++; }
          continue;
        }
        const tk = q.symbol;
        const regLast = parseNum(q.last);
        const prevClose = parseNum(q.previous_day_closing);
        const regChg = parseNum(q.change) ?? (regLast != null && prevClose != null ? regLast - prevClose : 0);
        const regPct = parseNum(q.change_pct) ?? (prevClose ? (regChg / prevClose) * 100 : 0);
        const ext = q.ExtendedMktQuote || null;
        const extLast = ext ? parseNum(ext.last) : null;
        const extChg = ext ? parseNum(ext.change) : null;
        const extPct = ext ? parseNum(ext.change_pct) : null;
        const st = q.curmktstatus || "";
        const extType = ext?.type || "";

        let livePx = regLast, refClose = prevClose || regLast, dayChg = regChg, dayChgPct = regPct;
        let marketLabel = "장마감", statusDetail = "정규장 마감";

        if (st === "REG_MKT") {
          marketLabel = "정규장"; statusDetail = "정규장 진행 중";
        } else if ((st === "PRE_MKT" || extType === "PRE_MKT") && extLast != null) {
          livePx = extLast; refClose = regLast || prevClose;
          dayChg = extChg ?? (livePx - refClose);
          dayChgPct = extPct ?? (refClose ? (dayChg / refClose) * 100 : 0);
          // 한국시간 11:00~18:00은 주간거래, 18:00~23:30은 프리마켓
          const km = (() => { const p = kstParts(Date.now()); return p.h * 60 + p.min; })();
          const daySess = km >= 11 * 60 && km < 18 * 60 ? "주간거래" : "프리마켓";
          marketLabel = daySess;
          statusDetail = st === "PRE_MKT" ? daySess + " 진행 중" : daySess + " 마감";
        } else if ((st === "POST_MKT" || extType === "POST_MKT") && extLast != null) {
          livePx = extLast; refClose = regLast || prevClose;
          dayChg = extChg ?? (livePx - refClose);
          dayChgPct = extPct ?? (refClose ? (dayChg / refClose) * 100 : 0);
          marketLabel = "애프터마켓";
          statusDetail = st === "POST_MKT" ? "애프터마켓 진행 중" : "애프터마켓 마감";
        }

        if (livePx != null) {
          live.quotes[tk] = {
            ticker: tk, ccy: "USD",
            exchange: q.exchange || live.quotes[tk]?.exchange || "NASDAQ",
            livePrice: livePx, regClose: regLast ?? livePx, refClose: refClose ?? livePx,
            dayChg: Number(dayChg.toFixed(2)), dayChgPct: Number(dayChgPct.toFixed(2)),
            marketLabel, statusDetail, source: "live",
          };
          liveHits++;
        }
      }
      if (liveHits > 0 && onPartial) { live.status = "live"; live.updatedLabel = fmtKstStamp(Date.now()); onPartial(); }
    } catch {
      try {
        const fxj = await fetchJsonTimeout("https://open.er-api.com/v6/latest/USD", 6000);
        const r = fxj?.rates?.KRW;
        if (r && r > 800 && r < 2500) { live.fx = r; live.fxSource = "ER-API"; }
      } catch {}
    }
  })();

  const krPromises = krTickers.map(async tk => {
    if (krProxyOk(tk)) {
      try {
        const info = await fetchKrNxt(tk);
        if (info) {
          const q = krQuoteFromNxt(tk, info, live.quotes[tk]);
          live.quotes[tk] = q;
          const ch = buildKrNxtChart(info, q);
          if (ch) live.charts[tk + ":1d"] = ch;
          liveHits++;
          return;
        }
      } catch {}
    }
    const url = "https://ts-api.cnbc.com/harmony/app/charts/1D.json?symbol=" + encodeURIComponent(tk + "-KR");
    try {
      const j = await fetchJsonTimeout(url, 8000);
      const bars = j?.barData?.priceBars;
      if (!Array.isArray(bars) || !bars.length) return;
      const livePx = parseNum(bars[bars.length - 1].close);
      if (livePx == null) return;
      const prev = live.quotes[tk];
      const refClose = prev?.refClose || parseNum(bars[0].open) || livePx;
      const dayChg = Math.round(livePx - refClose);
      const dayChgPct = refClose ? Number(((dayChg / refClose) * 100).toFixed(2)) : 0;
      const openNow = isKrxOpenNow();
      live.quotes[tk] = {
        ticker: tk, ccy: "KRW", exchange: "KRX",
        livePrice: Math.round(livePx), regClose: Math.round(livePx), refClose: Math.round(refClose),
        dayChg, dayChgPct,
        marketLabel: openNow ? "정규장" : "정규장 마감",
        statusDetail: openNow ? "정규장 진행 중" : "정규장 마감",
        source: "live",
      };
      live.charts[tk + ":1d"] = buildChartFromCnbcBars(bars, "1d", false, refClose, live.quotes[tk]);
      liveHits++;
    } catch {}
  });

  await Promise.all([usPromise, ...krPromises]);
  live.liveCount = liveHits;
  if (liveHits > 0) {
    live.status = "live";
    live.updatedLabel = fmtKstStamp(Date.now());
  } else {
    live.status = "snapshot";
  }
}

function downsampleBars(bars, maxPts = 64) {
  if (bars.length <= maxPts) return bars;
  const out = [];
  const step = (bars.length - 1) / (maxPts - 1);
  for (let i = 0; i < maxPts - 1; i++) out.push(bars[Math.round(i * step)]);
  out.push(bars[bars.length - 1]);
  return out;
}

function buildChartFromCnbcBars(rawBars, period, isUsd, refOverride, quote) {
  const clean = rawBars
    .map(b => ({ t: b.tradeTimeinMills || 0, tt: String(b.tradeTime || ""), o: parseNum(b.open), h: parseNum(b.high), l: parseNum(b.low), c: parseNum(b.close) }))
    .filter(b => b.c != null && b.t > 0);
  if (!clean.length) return null;

  let bars = clean, splitIdx = -1, splitLabels = null;
  if (isUsd && period === "pre") {
    // 11:00~23:30 KST(주간거래·프리마켓) 중 가장 최근 KST 날짜의 분봉만 사용 (전일 분봉 혼입 방지)
    const preBars = clean.filter(b => { const p = kstParts(b.t); const m = p.h * 60 + p.min; return m >= 11 * 60 && m <= 23 * 60 + 30; });
    if (preBars.length >= 1) {
      const lastDay = Math.max(...preBars.map(b => kstDayKey(b.t)));
      bars = preBars.filter(b => kstDayKey(b.t) === lastDay);
    } else return null;
  } else if (isUsd && period === "1d") {
    // 정규장 23:30 KST ~ 다음 날 애프터마켓 10:00 KST를 하나의 세션으로 묶고 가장 최근 세션만 사용
    const regPost = clean.filter(b => { const p = kstParts(b.t); const m = p.h * 60 + p.min; return m >= 23 * 60 + 30 || m <= 10 * 60; });
    if (regPost.length >= 1) {
      const sess = b => { const p = kstParts(b.t); const m = p.h * 60 + p.min; return m <= 10 * 60 ? kstDayKey(b.t - 86400000) : kstDayKey(b.t); };
      const lastSess = Math.max(...regPost.map(sess));
      bars = regPost.filter(b => sess(b) === lastSess);
    } else return null;
  } else if (period === "1m") bars = clean.slice(-22);
  else if (period === "3m") bars = clean.slice(-65);
  else if (period === "6m") bars = clean.slice(-130);
  else if (period === "1y") bars = clean.slice(-252);

  const hi = Math.max(...bars.map(b => b.h ?? b.c));
  const lo = Math.min(...bars.map(b => b.l ?? b.c));
  const op = bars[0].o ?? bars[0].c;
  const last = bars[bars.length - 1].c;
  const base = refOverride != null ? refOverride : bars[0].c;
  const sampled = downsampleBars(bars, 64);

  if (isUsd && period === "pre") {
    splitIdx = sampled.findIndex(b => kstParts(b.t).h >= 18);
    if (splitIdx > 0 && splitIdx < sampled.length - 1) splitLabels = ["주간거래", "프리마켓"];
    else splitIdx = -1;
  } else if (isUsd && period === "1d") {
    splitIdx = sampled.findIndex(b => { const h = kstParts(b.t).h; return h >= 6 && h <= 10; });
    if (splitIdx > 0 && splitIdx < sampled.length - 1) splitLabels = ["정규장", "애프터마켓"];
    else splitIdx = -1;
  }

  const rnd = v => isUsd ? Number(v.toFixed(2)) : Math.round(v);
  const labels = sampled.map(b => {
    if (period === "pre" || period === "1d") return fmtKstHM(b.t);
    if (period === "1w" || period === "1m" || period === "3m" || period === "6m") return fmtKstMD(b.t);
    return fmtKstYMD(b.t);
  });
  const values = sampled.map(b => rnd(b.c));
  const chg = rnd(last - base);
  const chgPct = base ? Number((((last - base) / base) * 100).toFixed(2)) : 0;

  let status = null, hours = null;
  if (isUsd && period === "pre") {
    status = (quote?.statusDetail || "프리마켓") + " · " + usd(last) + " (시가 " + usd(op) + ")";
    hours = "주간거래 11:00–18:00 · 프리마켓 18:00–23:30 (한국시간)";
  } else if (isUsd && period === "1d") {
    status = (quote?.marketLabel === "정규장" ? "정규장 진행 중" : "애프터마켓 마감") + " · " + usd(last) + " (시가 " + usd(op) + ")";
    hours = "정규장 23:30–06:00 · 애프터마켓 06:00–10:00 (한국시간)";
  } else if (!isUsd && period === "1d") {
    status = (quote?.statusDetail || "정규장 마감") + " · " + won(last) + " (시가 " + won(op) + ")";
    hours = "정규장 09:00–15:30 (한국시간)";
  }

  const ts = sampled.map(b => b.t);
  const tt = sampled.map(b => b.tt);
  return { labels, values, ts, tt, high: rnd(hi), low: rnd(lo), open: rnd(op), last: rnd(last), ref: rnd(base), chg, chgPct, status, hours, splitIdx, splitLabels, live: true };
}

async function fetchLiveChart(D, live, ticker, isUsd, period) {
  const key = ticker + ":" + period;
  if (live.charts[key]?.live) return live.charts[key];
  if (!isUsd && period === "1d" && krProxyOk(ticker)) {
    try {
      const info = await fetchKrNxt(ticker);
      if (info) {
        if (live.quotes[ticker]?.source !== "naver") live.quotes[ticker] = krQuoteFromNxt(ticker, info, live.quotes[ticker]);
        const ch = buildKrNxtChart(info, live.quotes[ticker]);
        if (ch) { live.charts[key] = ch; return ch; }
      }
    } catch {}
  }
  const sym = isUsd ? ticker : ticker + "-KR";
  const ep = { pre: "1D", "1d": "1D", "1w": "5D", "1m": "1M", "3m": "1M", "6m": "1M", "1y": "1Y", all: "ALL" }[period] || "1D";
  try {
    const j = await fetchJsonTimeout("https://ts-api.cnbc.com/harmony/app/charts/" + ep + ".json?symbol=" + encodeURIComponent(sym), 8000);
    const bars = j?.barData?.priceBars;
    if (!Array.isArray(bars) || bars.length < 2) return null;
    const q = live.quotes[ticker];
    const refOverride = (period === "pre" || period === "1d") ? q?.refClose : null;
    const built = buildChartFromCnbcBars(bars, period, isUsd, refOverride, q);
    if (built) { live.charts[key] = built; return built; }
  } catch {}
  return null;
}

// ---------- v31: 보유종목 행 미니 일중 차트 (토스 스타일 스파크라인) ----------
// 기존 1일 차트 조회(fetchLiveChart: 국내 KRX+NXT 프록시, 해외 CNBC 1D)와 live.charts 캐시를 그대로 쓰고,
// 같은 티커는 한 번만 조회해 모든 계좌 행이 공유한다. 로딩 중·실패 시에는 빈 자리만 유지한다.
const sparkStore = new Map(); // ticker -> { st: "loading"|"done"|"fail", data }
function sparkSnapshot(D, tk) {
  const s = D?.liveSnapshot?.tickers?.[tk]?.charts?.["1d"];
  return s && Array.isArray(s.values) && s.values.length >= 2 ? s : null;
}
function sparkSlotEl(h) {
  return el("div", { class: "h-spark", "data-tk": h.ticker, "data-usd": h.isUsd ? "1" : "0", "aria-hidden": "true" });
}
// 구간 구분: 0=앞쪽 장외(국내 프리마켓), 1=정규장, 2=뒤쪽 장외(국내 애프터마켓·미국 애프터마켓)
function sparkSessions(ch, isUsd) {
  const labs = Array.isArray(ch.labels) ? ch.labels : [];
  return ch.values.map((_, i) => {
    const m = hmOf(labs[i]);
    if (m == null) return 1;
    if (isUsd) return (m >= 6 * 60 && m <= 10 * 60 + 5) ? 2 : 1;
    if (m < 9 * 60) return 0;
    if (m > 15 * 60 + 30) return 2;
    return 1;
  });
}
function sparkSvg(ch, isUsd, refOverride) {
  const vals = (ch.values || []).map(Number);
  const n = vals.length;
  if (n < 2 || vals.some(v => !Number.isFinite(v))) return null;
  const W = 100, H = 40, PX = 2, PY = 5;
  const refRaw = Number.isFinite(refOverride) && refOverride > 0 ? refOverride : +ch.ref;
  const ref = Number.isFinite(refRaw) && refRaw > 0 ? refRaw : null;
  let mn = Math.min(...vals), mx = Math.max(...vals);
  if (ref != null && ref >= mn * 0.9 && ref <= mx * 1.1) { mn = Math.min(mn, ref); mx = Math.max(mx, ref); }
  const pad = (mx - mn) * 0.12 || Math.abs(mx) * 0.005 || 1;
  const lo = mn - pad, hi = mx + pad;
  const x = i => PX + (i * (W - 2 * PX)) / (n - 1);
  const y = v => PY + (1 - (v - lo) / (hi - lo || 1)) * (H - 2 * PY);
  const sess = sparkSessions(ch, isUsd);
  const lastS = sess[n - 1];
  // 마지막(현재) 구간이 활성 구간, 그 앞 구간들은 차분한 회색
  let a0 = 0;
  while (a0 < n && sess[a0] !== lastS) a0++;
  const f = v => v.toFixed(1);
  const UP = "var(--ch-up)", DN = "var(--ch-dn)";
  const up = ref != null ? vals[n - 1] >= ref : !(ch.chg < 0);
  const col = up ? UP : DN;
  const split = ref != null && ref >= lo && ref <= hi;
  const ry = split ? y(ref) : null;
  const uid = "spk_" + Math.random().toString(36).slice(2, 9);
  const svg = sv("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", class: "h-spark-svg" });
  const defs = sv("defs"); svg.append(defs);
  const path = (a, b) => { let d = ""; for (let i = a; i <= b; i++) d += (i === a ? "M" : "L") + f(x(i)) + " " + f(y(vals[i])); return d; };
  const st = a0 > 0 ? a0 - 1 : 0;
  const actD = path(st, n - 1);
  const lineAttrs = c => ({ fill: "none", stroke: c, "stroke-width": 0.9, "stroke-linejoin": "round", "stroke-linecap": "round", "vector-effect": "non-scaling-stroke" });

  // 앞쪽 회색 구간 + 구간 경계 세로 점선
  let s = 0;
  while (s < a0) {
    let e = s;
    while (e + 1 < a0 && sess[e + 1] === sess[s]) e++;
    const end = Math.min(e + 1, n - 1);
    if (end > s) svg.append(sv("path", { d: path(s, end), fill: "none", stroke: "var(--spark-pre)", "stroke-width": 0.75, "stroke-linejoin": "round", "stroke-linecap": "round", "vector-effect": "non-scaling-stroke" }));
    s = e + 1;
  }

  // v34: 면적은 선 쪽이 은은하고 기준선(또는 아래) 쪽으로 사라지는 세로 그라데이션, 기준선은 활성 구간 시작부터 오른쪽 끝까지
  const grad = (id, c, y1, y2, o1, o2) => {
    const g = sv("linearGradient", { id, gradientUnits: "userSpaceOnUse", x1: 0, y1: f(y1), x2: 0, y2: f(y2) });
    g.append(sv("stop", { offset: "0%", "stop-color": c, "stop-opacity": o1 }), sv("stop", { offset: "100%", "stop-color": c, "stop-opacity": o2 }));
    defs.append(g);
  };
  if (split) {
    const cu = sv("clipPath", { id: uid + "_u" }), cd = sv("clipPath", { id: uid + "_d" });
    cu.append(sv("rect", { x: 0, y: 0, width: W, height: Math.max(0, ry) }));
    cd.append(sv("rect", { x: 0, y: f(ry), width: W, height: Math.max(0, H - ry) }));
    defs.append(cu, cd);
    grad(uid + "_gu", UP, 0, ry, 0.13, 0.01);
    grad(uid + "_gd", DN, ry, H, 0.01, 0.13);
    const areaD = actD + " L" + f(x(n - 1)) + " " + f(ry) + " L" + f(x(st)) + " " + f(ry) + " Z";
    svg.append(sv("path", { d: areaD, fill: "url(#" + uid + "_gu)", "clip-path": "url(#" + uid + "_u)" }));
    svg.append(sv("path", { d: areaD, fill: "url(#" + uid + "_gd)", "clip-path": "url(#" + uid + "_d)" }));
    svg.append(sv("line", { x1: f(x(st)), x2: W, y1: f(ry), y2: f(ry), stroke: "var(--spark-ref)", "stroke-width": 0.75, "stroke-dasharray": "3 2.5", "vector-effect": "non-scaling-stroke" }));
    svg.append(sv("path", { d: actD, ...lineAttrs(UP), "clip-path": "url(#" + uid + "_u)" }));
    svg.append(sv("path", { d: actD, ...lineAttrs(DN), "clip-path": "url(#" + uid + "_d)" }));
  } else {
    const base = H - 1;
    grad(uid + "_g", col, 0, base, 0.13, 0);
    svg.append(sv("path", { d: actD + " L" + f(x(n - 1)) + " " + base + " L" + f(x(st)) + " " + base + " Z", fill: "url(#" + uid + "_g)" }));
    svg.append(sv("path", { d: actD, ...lineAttrs(col) }));
  }
  const dot = el("i", { class: "h-spark-dot" });
  dot.style.left = x(n - 1) + "%";
  dot.style.top = (y(vals[n - 1]) / H) * 100 + "%";
  dot.style.background = col; dot.style.color = col;
  return [svg, dot];
}
function sparkPaint(slot, D) {
  const tk = slot.dataset.tk, isUsd = slot.dataset.usd === "1";
  const rec = sparkStore.get(tk);
  const ch = rec?.data || sparkSnapshot(D, tk);
  if (!ch) { slot.replaceChildren(); return; }
  try {
    const q = currentLive?.quotes?.[tk];
    const refQ = q && Number.isFinite(q.livePrice) && Number.isFinite(q.dayChg) ? q.livePrice - q.dayChg : null;
    const r = sparkSvg(ch, isUsd, refQ);
    slot.replaceChildren(...(r || []));
  } catch { slot.replaceChildren(); }
}
function sparkFillAll(D, live) {
  const slots = [...document.querySelectorAll(".hold-sec .h-spark[data-tk]")];
  if (!slots.length || !live) return;
  const groups = new Map();
  for (const s of slots) { if (!groups.has(s.dataset.tk)) groups.set(s.dataset.tk, s.dataset.usd === "1"); }
  for (const s of slots) sparkPaint(s, D);
  for (const [tk, isUsd] of groups) {
    let rec = sparkStore.get(tk);
    if (rec && (rec.st === "loading" || rec.st === "done")) continue;
    rec = { st: "loading", data: rec?.data || null };
    sparkStore.set(tk, rec);
    Promise.resolve().then(() => fetchLiveChart(D, live, tk, isUsd, "1d")).then(ch => {
      if (ch && ch.values && ch.values.length >= 2) { rec.st = "done"; rec.data = ch; }
      else rec.st = "fail";
    }).catch(() => { rec.st = "fail"; }).then(() => {
      if (!currentData) return;
      for (const s of document.querySelectorAll('.hold-sec .h-spark[data-tk="' + CSS.escape(tk) + '"]')) sparkPaint(s, currentData);
    });
  }
}

// ---------- 실시간 포트폴리오 재계산 ----------
function computeView(D, live) {
  const fx = live.fx || 1334.7;
  const cashKrw = D.cash?.krw || 0;
  const cashUsd = D.cash?.usd || null;
  const cashUsdKrw = cashUsd != null ? Math.round(cashUsd * fx) : (D.cash?.usdKrw || 0);
  const cashTotal = cashKrw + cashUsdKrw;
  const loan = D.loan || 0;

  let holdingsSum = 0;
  let dayDeltaSum = 0;

  const holdings = D.holdings.map(h => {
    const ex = h.extra || {};
    const tk = ex.ticker;
    const isUsd = ex.ccy === "USD";
    const qty = ex.qty || 0;
    const cost = h.cost != null ? h.cost : (h.val - h.pnl);
    const q = tk ? live.quotes[tk] : null;
    const px = q?.livePrice ?? parseNum(h.px) ?? 0;
    const val = qty > 0 && px > 0 ? Math.round(isUsd ? px * qty * fx : px * qty) : h.val;
    const valUsd = isUsd && qty > 0 && px > 0 ? px * qty : null;
    const pnl = val - cost;
    const ret = cost > 0 ? (pnl / cost) * 100 : h.ret;
    const avgNum = parseNum(ex.avg);
    const pnlUsd = isUsd && avgNum != null && qty > 0 ? (px - avgNum) * qty : null;

    const dayChgUnit = q?.dayChg ?? 0;
    const dayChgPct = q?.dayChgPct ?? 0;
    const dayChgKrw = qty > 0 ? Math.round(isUsd ? dayChgUnit * qty * fx : dayChgUnit * qty) : 0;
    const dayChgUsd = isUsd && qty > 0 ? dayChgUnit * qty : null;

    holdingsSum += val;
    dayDeltaSum += dayChgKrw;

    return {
      ...h,
      shortName: h.shortName || h.name.replace(/s*([A-Z0-9.]+)s*$/, ""),
      cost, isUsd, ticker: tk,
      exchange: q?.exchange || (isUsd ? "NASDAQ" : "KRX"),
      livePx: px,
      livePxKrw: isUsd ? Math.round(px * fx) : Math.round(px),
      liveVal: val, liveValUsd: valUsd,
      livePnl: pnl, livePnlUsd: pnlUsd, liveRet: ret,
      dayChgUnit, dayChgPct, dayChgKrw, dayChgUsd,
      marketLabel: q?.marketLabel || "장마감",
      statusDetail: q?.statusDetail || "장마감",
      avgNum,
    };
  });

  const total = holdingsSum + cashTotal;
  const costTotal = D.hero.cost;
  const pnlTotal = total - costTotal;
  const pnlPct = costTotal ? (pnlTotal / costTotal) * 100 : 0;
  const prevTotal = total - dayDeltaSum;
  const deltaPct = prevTotal ? (dayDeltaSum / prevTotal) * 100 : 0;
  const netAsset = total - loan;

  for (const h of holdings) h.liveW = total > 0 ? (h.liveVal / total) * 100 : h.w;

  return {
    fx, cashKrw, cashUsd, cashUsdKrw, cashTotal, loan,
    collateralRatio: D.collateralRatio,
    total, netAsset, costTotal, pnlTotal, pnlPct,
    dayDelta: dayDeltaSum, deltaPct, holdings,
  };
}

// ---------- 종목 배지 SVG ----------
function badgeEl(badge, large = false) {
  const b = badge || { bg: "#263047", fg: "#e8ebf2", mark: "•", kind: "mono" };
  const wrap = el("div", { class: "badge" + (large ? " lg" : ""), style: "background:" + b.bg });
  const svg = sv("svg", { viewBox: "0 0 40 40" });
  if (b.kind === "tesla") {
    svg.append(sv("path", { d: "M10 12.5 C15 10.6 25 10.6 30 12.5 L28.6 15.1 C25 14 22.8 14 21.8 15.2 L20 30 L18.2 15.2 C17.2 14 15 14 11.4 15.1 Z", fill: b.fg }));
  } else if (b.kind === "spacex") {
    const t = sv("text", { x: 20, y: 22.5, "text-anchor": "middle", fill: b.fg, "font-size": 6.4, "font-weight": 800, "letter-spacing": "0.6" });
    t.textContent = "SPACEX";
    svg.append(t, sv("path", { d: "M27 17 Q32 13 35.5 12", fill: "none", stroke: "#9aa8c7", "stroke-width": 1.1 }));
  } else if (b.kind === "sk") {
    // SK 행복날개 심볼: Wikimedia Commons "SK Hynix.svg"(SK hynix 공식 로고)의 심볼 경로 4개만 추출해 원 중앙에 배치
    const sym = sv("g", { transform: "translate(-8.9247 8.8235) scale(2.47706) translate(-17.656035 -115.48443) translate(0.13229139 -0.13228507)" });
    sym.append(sv("path", { d: "m 24.550904,121.91874 c -0.102658,3.5e-4 -0.153811,-0.0677 -0.167569,-0.18591 -0.01305,-0.11713 -0.5207,-4.75862 -0.595842,-5.461 -0.01094,-0.10266 -0.03634,-0.29105 -0.03669,-0.35807 -3.53e-4,-0.10795 0.0702,-0.1644 0.153106,-0.16475 0.240241,-0.001 1.550458,0.30586 2.940402,1.28058 -0.400755,0.11254 -1.125008,0.52917 -1.121833,1.39171 0.0028,0.76377 0.549275,1.18392 0.552097,1.9498 0.0046,1.24566 -1.427339,1.54693 -1.723672,1.54764", fill: "#f58025" }));
    sym.append(sv("path", { d: "m 27.131227,117.23664 c -0.452261,0.0854 -1.122539,0.49601 -1.120069,1.22167 0.0014,0.65899 0.540455,1.05869 0.542219,1.92193 0.0025,0.64982 -0.3556,1.08762 -0.74295,1.32997 0.156633,-0.0138 0.328083,-0.0229 0.516467,-0.0233 0.395816,-10e-4 0.634294,0.0367 0.649111,0.0392 l 2.028472,-2.4892 c -0.563386,-0.84349 -1.221317,-1.49789 -1.87325,-2.00025", fill: "#e31837" }));
    sym.append(sv("path", { d: "m 28.835143,123.95875 c 0.255764,-0.39758 0.287867,-1.03117 0.309386,-1.67605 0.02434,-0.60219 0.149578,-1.05516 0.95497,-1.05798 0.178152,-3.5e-4 0.348191,0.024 0.655813,0.0233 1.179689,-0.005 1.949803,-0.41134 2.428875,-0.67804 -0.978605,-0.62407 -2.407355,-1.26154 -4.179711,-1.33315 -0.115711,0.32597 -1.013883,2.82363 -1.081969,3.02542 0.01023,0.012 0.167569,0.18803 0.364067,0.53199 0.289983,0.47237 0.445558,0.87242 0.548569,1.16452", fill: "#e31837" }));
    sym.append(sv("path", { d: "m 28.95163,124.29001 c 0.02187,0.0579 0.04233,0.10654 0.06315,0.14041 0.0321,0.054 0.07338,0.0787 0.124884,0.0787 0.0321,-3.5e-4 0.07161,-0.0113 0.115711,-0.031 0.106891,-0.0494 4.342694,-2.02106 4.981575,-2.31563 0.09243,-0.0444 0.268463,-0.12312 0.325966,-0.15699 0.05997,-0.0342 0.08749,-0.084 0.08749,-0.13476 -3.53e-4,-0.0286 -0.0085,-0.0572 -0.02469,-0.0833 -0.08008,-0.12911 -0.489656,-0.56409 -1.17475,-1.03928 -0.543984,0.29951 -1.393473,0.76271 -2.657122,0.76765 -0.309739,7e-4 -0.379589,-0.0201 -0.591256,-0.0194 -0.616656,0.002 -0.770819,0.266 -0.793397,0.80681 -0.0035,0.1023 -0.0056,0.23953 -0.01164,0.39052 -0.0194,0.48331 -0.07655,1.15006 -0.445911,1.59632", fill: "#f58025" }));
    svg.append(sym);
  } else if (b.kind === "plus") {
    svg.append(sv("path", { d: "M15 13 H12 V27 H15 M25 13 H28 V27 H25", fill: "none", stroke: b.fg, "stroke-width": 2.8, "stroke-linecap": "square" }));
  } else if (b.kind === "tiger") {
    const t1 = sv("text", { x: 20, y: 19, "text-anchor": "middle", fill: "#1d4f9f", "font-size": 8.4, "font-weight": 900 }); t1.textContent = "TIGER";
    const t2 = sv("text", { x: 20, y: 28, "text-anchor": "middle", fill: "#e67e22", "font-size": 7.5, "font-weight": 800 }); t2.textContent = "ETF";
    svg.append(t1, t2);
  } else {
    const t = sv("text", { x: 20, y: 23.5, "text-anchor": "middle", fill: b.fg, "font-size": b.mark.length > 3 ? 8.5 : 12, "font-weight": 800 });
    t.textContent = b.mark;
    svg.append(t);
  }
  wrap.append(svg);
  return wrap;
}

// ---------- 공통 상단 상태 필 ----------
function statusPillsEl(V, live) {
  const dotCls = live.status === "live" ? "live-dot" : live.status === "loading" ? "live-dot loading" : "live-dot snap";
  const stamp = live.status === "loading" ? "조회 중..." : (live.updatedLabel || "-");
  return el("div", { class: "status-pills num" },
    el("div", { class: "spill", title: "시세 기준" }, el("span", { class: dotCls }), el("b", {}, stamp.replace(/\.\s+(?=\d)/g, "."))),
    el("div", { class: "spill" }, "USD ", el("b", {}, Math.round(V.fx).toLocaleString("ko-KR") + "원"))
  );
}

// ---------- 중앙 플로팅 글래스 팝업 공통 래퍼 ----------
// 배경 스크롤 잠금(iOS Safari/PWA): 열린 팝업 수를 세고, 마지막 팝업이 닫힐 때만 해제한다.
let modalOpenCount = 0;
let savedScrollY = 0;
let unlockTimer = 0;
function lockPageScroll() {
  clearTimeout(unlockTimer);
  if (modalOpenCount === 0 && !document.body.classList.contains("modal-open")) {
    savedScrollY = window.scrollY || window.pageYOffset || 0;
    const st = document.body.style;
    st.position = "fixed"; st.top = "-" + savedScrollY + "px"; st.left = "0"; st.right = "0"; st.width = "100%"; st.overflow = "hidden";
    document.documentElement.style.overflow = "hidden";
    document.body.classList.add("modal-open");
  }
  modalOpenCount++;
}
function releasePageScroll() {
  modalOpenCount = Math.max(0, modalOpenCount - 1);
  if (modalOpenCount > 0) return;
  // 구성 팝업 → 종목 차트 팝업 전환처럼 바로 새 팝업이 열리면 잠금을 유지한다.
  clearTimeout(unlockTimer);
  unlockTimer = setTimeout(() => {
    if (modalOpenCount > 0 || document.querySelector(".modal-bg")) return;
    const st = document.body.style;
    st.position = ""; st.top = ""; st.left = ""; st.right = ""; st.width = ""; st.overflow = "";
    document.documentElement.style.overflow = "";
    document.body.classList.remove("modal-open");
    window.scrollTo(0, savedScrollY);
  }, 0);
}

function mountFloatingModal(contentNodes, onCloseCb) {
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    bg.remove();
    document.removeEventListener("keydown", onKey);
    releasePageScroll();
    if (onCloseCb) onCloseCb();
  };
  const onKey = e => { if (e.key === "Escape") close(); };
  document.addEventListener("keydown", onKey);
  const modal = el("div", { class: "modal", onclick: e => e.stopPropagation() }, ...contentNodes(close));
  const bg = el("div", { class: "modal-bg", onclick: close }, modal);
  // 배경(딤) 위에서 시작한 터치·휠은 뒤로 전달되지 않게 막는다. 팝업 안 스크롤은 허용한다.
  const blockBg = e => { if (!modal.contains(e.target) && e.cancelable) e.preventDefault(); };
  bg.addEventListener("touchmove", blockBg, { passive: false });
  bg.addEventListener("wheel", blockBg, { passive: false });
  lockPageScroll();
  document.body.append(bg);
  return close;
}

// ---------- 종목 상세 차트 팝업 (첨부 a02749a2 동일 구성) ----------

// ---------- 고정 장 시간축 (1일 / 주간·프리마켓) ----------
function sunIcon() {
  const s = sv("svg", { viewBox: "0 0 24 24", width: 17, height: 17, fill: "none", stroke: "currentColor", "stroke-width": 1.7, "stroke-linecap": "round", "aria-hidden": "true" });
  s.append(sv("circle", { cx: 12, cy: 12, r: 4 }));
  const rays = [[12, 2.2, 12, 4.6], [12, 19.4, 12, 21.8], [2.2, 12, 4.6, 12], [19.4, 12, 21.8, 12], [5.1, 5.1, 6.8, 6.8], [17.2, 17.2, 18.9, 18.9], [5.1, 18.9, 6.8, 17.2], [17.2, 6.8, 18.9, 5.1]];
  for (const [x1, y1, x2, y2] of rays) s.append(sv("line", { x1, y1, x2, y2 }));
  s.style.display = "block";
  return s;
}
function tzParts(ms, tz) {
  const d = new Date(ms);
  const f = new Intl.DateTimeFormat("en-US", { timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
  const o = {};
  for (const p of f.formatToParts(d)) o[p.type] = p.value;
  return { y: +o.year, m: +o.month, d: +o.day, h: (+o.hour) % 24, min: +o.minute };
}
const ymdKey = p => p.y * 10000 + p.m * 100 + p.d;
function hmOf(label) { const m = /^\s*(\d{1,2}):(\d{2})/.exec(label || ""); return m ? (+m[1]) * 60 + (+m[2]) : null; }

// 차트 포인트별 축 위치(분). US는 ET, 국내는 KST 기준.
function axisOffsets(ch, period, isUsd) {
  const n = ch.values.length;
  const out = new Array(n).fill(null);
  if (isUsd && Array.isArray(ch.tt) && ch.tt.length === n && ch.tt.every(s => /^\d{12,14}$/.test(s))) {
    const keys = ch.tt.map(s => +s.slice(0, 8));
    if (period === "1d") {
      const reg = ch.tt.map((s, i) => { const m = (+s.slice(8, 10)) * 60 + (+s.slice(10, 12)); return m >= 570 && m <= 1200 ? keys[i] : null; }).filter(k => k != null);
      const day = reg.length ? Math.max(...reg) : Math.max(...keys);
      ch.tt.forEach((s, i) => { if (keys[i] === day) { const m = (+s.slice(8, 10)) * 60 + (+s.slice(10, 12)); if (m >= 570 && m <= 1200) out[i] = m - 570; } });
      return out;
    }
    if (period === "pre") {
      // 21:00 ET(전일) ~ 09:30 ET
      const eve = ch.tt.map((s, i) => ((+s.slice(8, 10)) >= 20 ? keys[i] : null)).filter(k => k != null);
      const morn = ch.tt.map((s, i) => { const hh = +s.slice(8, 10); return hh < 9 || (hh === 9 && +s.slice(10, 12) <= 30) ? keys[i] : null; }).filter(k => k != null);
      const eveDay = eve.length ? Math.max(...eve) : null;
      const mornDay = morn.length ? Math.max(...morn) : null;
      ch.tt.forEach((s, i) => {
        const m = (+s.slice(8, 10)) * 60 + (+s.slice(10, 12));
        if (eveDay != null && keys[i] === eveDay && m >= 21 * 60) out[i] = m - 21 * 60;
        else if (mornDay != null && keys[i] === mornDay && m <= 570) out[i] = m + 180;
      });
      return out;
    }
  }
  if (Array.isArray(ch.ts) && ch.ts.length === n) {
    const ps = ch.ts.map(t => tzParts(t, isUsd ? "America/New_York" : "Asia/Seoul"));
    if (!isUsd && period === "1d") {
      const day = Math.max(...ps.map(ymdKey));
      const st = ch.krNxt ? 480 : 540, en = ch.krNxt ? 1200 : 930;
      ps.forEach((p, i) => { if (ymdKey(p) === day) { const m = p.h * 60 + p.min; if (m >= st && m <= en) out[i] = m - st; } });
      return out;
    }
  }
  // 스냅샷(라벨만 있음): 라벨은 KST HH:MM
  const ks = (ch.labels || []).map(hmOf);
  let shift = 0;
  for (let i = 1; i < ks.length; i++) if (ks[i] != null && ks[i - 1] != null && ks[i] < ks[i - 1] - 60) shift = i;
  ks.forEach((k, i) => {
    if (k == null) return;
    if (!isUsd && period === "1d") { const st = ch.krNxt ? 480 : 540, en = ch.krNxt ? 1200 : 930; if (k >= st && k <= en) out[i] = k - st; return; }
    const e = (k - 14 * 60 + 1440) % 1440; // KST → ET(겨울, -14h)
    if (period === "1d") { if (e >= 570 && e <= 1200) out[i] = e - 570; }
    else if (period === "pre") {
      if (i < shift && e >= 1260) out[i] = e - 1260;
      else if (i >= shift && e <= 570) out[i] = e + 180;
      else if (shift === 0 && e >= 1260) out[i] = e - 1260;
    }
  });
  return out;
}
function axisSpec(period, isUsd, ch) {
  if (isUsd && period === "1d") return { span: 630, ticks: [[0, "09:30", "start"], [390, "16:00", "middle"], [630, "20:00", "end"]], shadeFrom: 390, shadeLabel: "애프터마켓", splitLabels: null };
  if (isUsd && period === "pre") return { span: 750, ticks: [[0, "21:00", "start"], [420, "04:00", "middle"], [750, "09:30", "end"]], shadeFrom: 420, shadeLabel: null, splitLabels: ["주간거래", "프리마켓"] };
  if (!isUsd && period === "1d" && ch?.krNxt) {
    // 08:00 ~ 20:00: 프리마켓(08:00~09:00)·애프터마켓(15:30~20:00) 음영, 정규장(09:00~15:30)은 기본 배경
    return { span: 720, ticks: [[0, "08:00", "start"], [60, "09:00", "middle"], [450, "15:30", "middle"], [720, "20:00", "end"]],
      shades: [[0, 60], [450, 720]], shadeFrom: null, shadeLabel: null, splitLabels: null,
      zones: [[30, "프리마켓"], [255, "정규장"], [585, "애프터마켓"]] };
  }
  if (!isUsd && period === "1d") return { span: 390, ticks: [[0, "09:00", "start"], [195, "12:15", "middle"], [390, "15:30", "end"]], shadeFrom: null, shadeLabel: null, splitLabels: null };
  return null;
}

const PERIOD_META = {
  pre: { label: "sun", refText: "전일 종가 대비", sun: true },
  "1d": { label: "1일", refText: "전일 종가 대비" },
  "1w": { label: "1주", refText: "1주 전 종가 대비" },
  "1m": { label: "1개월", refText: "1개월 수익률" },
  "3m": { label: "3개월", refText: "3개월 수익률" },
  "6m": { label: "6개월", refText: "6개월 수익률" },
  "1y": { label: "1년", refText: "1년 수익률" },
  all: { label: "전체", refText: "전체 수익률" },
};

// 열려 있는 종목 팝업: 실시간 시세가 갱신되면 상단 가격·등락·보유 요약을 최신 값으로 다시 맞춘다
const holdingModalSyncs = new Set();
function syncOpenHoldingModals() { for (const fn of [...holdingModalSyncs]) { try { fn(); } catch {} } }

// SVG viewBox 확대/축소와 무관하게 점 반지름을 실제 CSS 픽셀 기준으로 맞춘다
function fitPxRadii(svg) {
  const apply = () => {
    const vb = svg.viewBox?.baseVal;
    const w = svg.getBoundingClientRect().width;
    if (!vb || !vb.width || !w) return;
    const k = vb.width / w; // viewBox 단위 / CSS px
    svg.querySelectorAll("[data-rpx]").forEach(c => c.setAttribute("r", (parseFloat(c.getAttribute("data-rpx")) * k).toFixed(2)));
    // v30: 차트 글자도 viewBox 배율과 무관하게 실제 CSS px 기준으로 맞춘다 (PC 큰 화면에서 확대되던 문제)
    svg.querySelectorAll("[data-fpx]").forEach(t => t.setAttribute("font-size", (parseFloat(t.getAttribute("data-fpx")) * k).toFixed(2)));
    svg._fitText?.();
    // v30: 모바일처럼 차트 폭이 좁을 때 커진 축 글자끼리 겹치면(국내 08:00·09:00) 뒤 라벨을 오른쪽으로 밀어 간격을 둔다
    const ax = [...svg.querySelectorAll(".ch-axis-label")];
    for (const t of ax) { if (t._x0 == null) t._x0 = parseFloat(t.getAttribute("x")); else t.setAttribute("x", t._x0); }
    for (let i = 1; i < ax.length; i++) {
      try {
        const prev = ax[i - 1].getBBox(), cur = ax[i].getBBox();
        const need = prev.x + prev.width + 5 * k;
        if (cur.x < need) ax[i].setAttribute("x", (parseFloat(ax[i].getAttribute("x")) + (need - cur.x)).toFixed(2));
      } catch (e) {}
    }
  };
  apply();
  requestAnimationFrame(apply);
  if (typeof ResizeObserver !== "undefined") {
    const ro = new ResizeObserver(apply);
    ro.observe(svg);
    svg._pxRo = ro;
  }
}
const NS = "non-scaling-stroke";

function openHoldingModal(h0, D, V0, live) {
  let h = h0, V = V0;
  const periods = h.isUsd ? ["pre", "1d", "1w", "1m", "3m", "6m", "1y", "all"] : ["1d", "1w", "1m", "3m", "6m", "1y", "all"];
  let curP = h.isUsd && (h.marketLabel === "프리마켓" || h.marketLabel === "주간거래") ? "pre" : "1d";
  let alive = true;
  let shownCh = null, hoverNow = -1;

  const priceRow = el("div", { class: "m-price-row num" });
  const chgRow = el("div", { class: "m-chg-row num" });
  const hlRow = el("div", { class: "m-hl-row num" });
  const statusEl = el("div", { class: "m-status num" });
  const hoursEl = el("div", { class: "m-hours" });
  const chartWrap = el("div", { class: "m-chart-wrap" });
  const pbar = el("div", { class: "pbar" });

  const fmtPx = v => h.isUsd ? usd(v) : won(v);
  const fmtChg = v => h.isUsd ? (v < 0 ? "-" : "") + usd(Math.abs(v)) : (v < 0 ? "-" : "") + won(Math.abs(v));

  const syncQuote = () => ["pre", "1d"].includes(curP) && h.livePx > 0;
  function updateHeader(ch, hoverIdx = -1) {
    const sync = syncQuote();
    const val = hoverIdx >= 0 ? ch.values[hoverIdx] : (sync ? h.livePx : ch.last);
    const base = sync && h.livePx - h.dayChgUnit > 0 ? h.livePx - h.dayChgUnit : (ch.ref ?? ch.values[0]);
    const diff = hoverIdx >= 0 ? (val - base) : (sync ? h.dayChgUnit : ch.chg);
    const diffPct = hoverIdx >= 0 ? (base ? (diff / base) * 100 : 0) : (sync ? h.dayChgPct : ch.chgPct);
    const cls = dir(diff);
    const arrow = diff > 0 ? "▲ " : diff < 0 ? "▼ " : "";

    priceRow.replaceChildren(...[
      el("span", { class: "m-price" }, fmtPx(val)),
      h.isUsd ? el("span", { class: "m-krw" }, "약 " + won(val * V.fx)) : null
    ].filter(Boolean));
    const refLabel = hoverIdx >= 0 ? (ch.labels[hoverIdx] || "") + " · " + PERIOD_META[curP].refText : PERIOD_META[curP].refText;
    chgRow.replaceChildren(
      el("span", { class: cls }, arrow + fmtChg(diff) + " (" + pct(diffPct) + ")"),
      el("span", { class: "m-chg-ref" }, refLabel)
    );
    hlRow.replaceChildren(
      el("span", {}, "최고", el("b", {}, fmtPx(ch.high))),
      el("span", {}, "최저", el("b", {}, fmtPx(ch.low)))
    );
    if (ch.status) {
      statusEl.style.display = "";
      const parts = ch.status.split(" · ");
      statusEl.replaceChildren(el("b", {}, parts[0]), parts.length > 1 ? " · " + parts.slice(1).join(" · ") : "");
    } else statusEl.style.display = "none";
    if (ch.hours) { hoursEl.style.display = ""; hoursEl.textContent = ch.hours; }
    else hoursEl.style.display = "none";
  }

  function renderChart(ch, loading = false) {
    shownCh = ch && ch.values && ch.values.length >= 2 ? ch : null;
    hoverNow = -1;
    chartWrap.replaceChildren();
    if (!ch || !ch.values || ch.values.length < 2) {
      chartWrap.append(el("div", { style: "height:180px;display:grid;place-items:center;color:var(--tx3);font-size:13px" }, loading ? "차트 불러오는 중..." : "차트 데이터 없음"));
      return;
    }
    updateHeader(ch, -1);

    // v29: 우측 Y축 금액 영역 제거, v26처럼 가로 전체 폭 + 차트 내부 기준선 라벨. 기준선 위 상승색·아래 하락색 분할(야후 스타일)은 유지
    const W = 380, H = 205, L = 8, R = 10, T = 18, B = 24, PR = W - R;
    const vals = ch.values, n = vals.length;
    const isDay = ["pre", "1d"].includes(curP);
    // 1일(주간·프리 포함): 전일 종가, 다기간(1주~전체): 기간 시작가
    const refRaw = isDay ? (syncQuote() && h.livePx - h.dayChgUnit > 0 ? h.livePx - h.dayChgUnit : (ch.ref ?? null)) : vals[0];
    const refVal = Number.isFinite(refRaw) && refRaw > 0 ? refRaw : null;
    const refCaption = (isDay ? "전일 종가 " : curP === "1w" ? "1주 전 종가 " : "기간 시작 ") + fmtPx(refVal);

    let minV = Math.min(...vals), maxV = Math.max(...vals);
    if (refVal != null && refVal >= minV * 0.88 && refVal <= maxV * 1.12) { minV = Math.min(minV, refVal); maxV = Math.max(maxV, refVal); }
    const pad = (maxV - minV) * 0.1 || (maxV * 0.01) || 1;
    const lo = minV - pad, hi = maxV + pad;
    const spec = axisSpec(curP, h.isUsd, ch);
    let offs = spec ? axisOffsets(ch, curP, h.isUsd) : null;
    const fixed = !!spec && offs.filter(o => o != null).length >= 1;
    if (fixed) {
      let prevO = -1;
      offs = offs.map(o => { if (o == null) return null; if (o < prevO) o = prevO; prevO = o; return o; });
    }
    const idxMap = [];
    for (let i = 0; i < n; i++) if (!fixed || offs[i] != null) idxMap.push(i);
    const x = i => fixed
      ? L + (Math.max(0, Math.min(spec.span, offs[i] ?? 0)) / spec.span) * (PR - L)
      : L + (i * (PR - L)) / Math.max(1, n - 1);
    const y = v => T + (1 - (v - lo) / (hi - lo || 1)) * (H - T - B);
    const i0 = idxMap[0], iN = idxMap[idxMap.length - 1];
    const curVal = vals[iN];
    const splitRef = refVal != null && refVal >= lo && refVal <= hi;
    const ry = splitRef ? y(refVal) : null;
    const isUp = ch.chg >= 0;
    const UP = "var(--ch-up)", DN = "var(--ch-dn)";
    const strokeCol = isUp ? UP : DN;
    const endCol = splitRef ? (vals[iN] >= refVal ? UP : DN) : strokeCol;
    const uid = "yh_" + Math.random().toString(36).slice(2, 8);

    const svg = sv("svg", { viewBox: "0 0 " + W + " " + H, class: "ch-yahoo" });
    const defs = sv("defs");
    svg.append(defs);

    // 세션 음영 (프리마켓·애프터마켓)
    if (fixed && spec.shades) {
      for (const [a, b] of spec.shades) {
        const xa = L + (a / spec.span) * (PR - L), xb = L + (b / spec.span) * (PR - L);
        svg.append(sv("rect", { x: xa, y: 0, width: xb - xa, height: H - B, fill: "var(--ch-shade)" }));
      }
      for (const b of [60, 450]) {
        const sx = L + (b / spec.span) * (PR - L);
        svg.append(sv("line", { x1: sx, x2: sx, y1: 0, y2: H - B, stroke: "var(--ch-shade-line)", "stroke-width": 0.75, "vector-effect": NS }));
      }
      for (const [c, txt] of spec.zones || []) {
        const t = sv("text", { x: L + (c / spec.span) * (PR - L), y: 11, "text-anchor": "middle", fill: "var(--ch-muted)", "font-size": 8.5, "data-fpx": 10, "letter-spacing": 0.3, opacity: 0.85 });
        t.textContent = txt; t.setAttribute("class", "ch-zone");
        svg.append(t);
      }
    } else if (fixed) {
      if (spec.shadeFrom != null) {
        const sx = L + (spec.shadeFrom / spec.span) * (PR - L);
        svg.append(sv("rect", { x: sx, y: 0, width: PR - sx, height: H - B, fill: "var(--ch-shade)" }));
        svg.append(sv("line", { x1: sx, x2: sx, y1: 0, y2: H - B, stroke: "var(--ch-shade-line)", "stroke-width": 0.75, "vector-effect": NS }));
        if (spec.shadeLabel) {
          const tR = sv("text", { x: PR - 2, y: 11, "text-anchor": "end", fill: "var(--ch-muted)", "font-size": 9.5, "data-fpx": 10.5 }); tR.textContent = spec.shadeLabel;
          svg.append(tR);
        }
        if (spec.splitLabels) {
          const tL = sv("text", { x: L + 2, y: 11, fill: "var(--ch-muted)", "font-size": 9.5, "data-fpx": 10.5 }); tL.textContent = spec.splitLabels[0];
          const tM = sv("text", { x: sx + 5, y: 11, fill: "var(--ch-muted)", "font-size": 9.5, "data-fpx": 10.5 }); tM.textContent = spec.splitLabels[1];
          svg.append(tL, tM);
        }
      }
    } else if (ch.splitIdx > 0 && ch.splitIdx < n - 1) {
      const sx = x(ch.splitIdx);
      svg.append(sv("rect", { x: sx, y: 0, width: PR - sx, height: H - B, fill: "var(--ch-shade)" }));
      svg.append(sv("line", { x1: sx, x2: sx, y1: 0, y2: H - B, stroke: "var(--ch-shade-line)", "stroke-width": 0.75, "vector-effect": NS }));
      if (ch.splitLabels) {
        if (curP === "pre") {
          const tL = sv("text", { x: L + 2, y: 11, fill: "var(--ch-muted)", "font-size": 9.5, "data-fpx": 10.5 }); tL.textContent = ch.splitLabels[0];
          const tR = sv("text", { x: sx + 5, y: 11, fill: "var(--ch-muted)", "font-size": 9.5, "data-fpx": 10.5 }); tR.textContent = ch.splitLabels[1];
          svg.append(tL, tR);
        } else {
          const tR = sv("text", { x: PR - 2, y: 11, "text-anchor": "end", fill: "var(--ch-muted)", "font-size": 9.5, "data-fpx": 10.5 }); tR.textContent = ch.splitLabels[1];
          svg.append(tR);
        }
      }
    }

    const mkGrad = (id, col, yA, yB, oA, oB) => {
      const g = sv("linearGradient", { id, gradientUnits: "userSpaceOnUse", x1: 0, y1: yA, x2: 0, y2: yB });
      g.append(sv("stop", { offset: "0%", "stop-color": col, "stop-opacity": oA }), sv("stop", { offset: "100%", "stop-color": col, "stop-opacity": oB }));
      defs.append(g);
    };
    const lineAttrs = col => ({ fill: "none", stroke: col, "stroke-width": 1.15, "stroke-linejoin": "round", "stroke-linecap": "round", "vector-effect": NS });

    if (idxMap.length >= 2) {
      const pathD = idxMap.map((i, k) => (k ? "L" : "M") + x(i).toFixed(1) + " " + y(vals[i]).toFixed(1)).join(" ");
      if (splitRef) {
        const cu = sv("clipPath", { id: uid + "_u" }), cd = sv("clipPath", { id: uid + "_d" });
        cu.append(sv("rect", { x: 0, y: 0, width: PR + 1, height: Math.max(0, ry) }));
        cd.append(sv("rect", { x: 0, y: ry, width: PR + 1, height: Math.max(0, H - ry) }));
        defs.append(cu, cd);
        // 선에서 기준선까지 채움: 기준선 쪽이 옅어지는 그라데이션
        mkGrad(uid + "_gu", UP, T, ry, 0.34, 0.04);
        mkGrad(uid + "_gd", DN, ry, H - B, 0.04, 0.34);
        const areaD = pathD + " L" + x(iN).toFixed(1) + " " + ry.toFixed(1) + " L" + x(i0).toFixed(1) + " " + ry.toFixed(1) + " Z";
        svg.append(sv("path", { class: "ch-fill-up", d: areaD, fill: "url(#" + uid + "_gu)", "clip-path": "url(#" + uid + "_u)" }));
        svg.append(sv("path", { class: "ch-fill-dn", d: areaD, fill: "url(#" + uid + "_gd)", "clip-path": "url(#" + uid + "_d)" }));
        svg.append(sv("path", { class: "ch-line ch-line-up", d: pathD, ...lineAttrs(UP), "clip-path": "url(#" + uid + "_u)" }));
        svg.append(sv("path", { class: "ch-line ch-line-dn", d: pathD, ...lineAttrs(DN), "clip-path": "url(#" + uid + "_d)" }));
      } else {
        mkGrad(uid + "_g", strokeCol, T, H - B, 0.26, 0);
        svg.append(sv("path", { d: pathD + " L" + x(iN).toFixed(1) + " " + (H - B) + " L" + x(i0).toFixed(1) + " " + (H - B) + " Z", fill: "url(#" + uid + "_g)" }));
        svg.append(sv("path", { class: "ch-line", d: pathD, ...lineAttrs(strokeCol) }));
      }
    } else if (idxMap.length === 1) {
      svg.append(sv("line", { class: "ch-line", x1: x(i0), x2: x(i0), y1: y(vals[i0]), y2: splitRef ? ry : H - B, stroke: endCol, "stroke-width": 1.15, "vector-effect": NS }));
    }

    // 기준선(전일 종가/기간 시작가): 얇은 점선 + v26 스타일 차트 내부 라벨(배경 배지)
    if (splitRef) {
      svg.append(sv("line", { class: "ch-base-line", x1: L, x2: PR, y1: ry, y2: ry, stroke: "var(--ch-ref)", "stroke-width": 0.9, "stroke-dasharray": "2 3", "vector-effect": NS }));
      const rt = sv("text", { x: PR - 2, y: Math.max(22, ry - 5), "text-anchor": "end", fill: "var(--ch-ref-tx)", "font-size": 9, "data-fpx": 10.5, "letter-spacing": 0.1 });
      rt._ry = ry;
      rt.setAttribute("class", "ch-ref-label");
      rt.textContent = refCaption;
      svg.append(rt);
      try {
        const bb = rt.getBBox();
        const k = svg.viewBox.baseVal.width / (svg.getBoundingClientRect().width || svg.viewBox.baseVal.width);
        const px = 3 * k, py = 1.25 * k;
        const bg = sv("rect", { class: "ch-ref-badge", x: bb.x - px, y: bb.y - py, width: bb.width + px * 2, height: bb.height + py * 2, rx: 2.5 * k, ry: 2.5 * k });
        svg.insertBefore(bg, rt);
        rt._badge = bg;
      } catch (e) {}
    }
    const cyEnd = y(curVal);

    // 끝점: 은은한 글로우 + 작은 솔리드 점
    svg.append(sv("circle", { class: "ch-end-glow", cx: x(iN), cy: cyEnd, r: 6.5, "data-rpx": 6.5, fill: endCol, opacity: "var(--ch-glow)" }));
    svg.append(sv("circle", { class: "ch-end-dot", cx: x(iN), cy: cyEnd, r: 3, "data-rpx": 3, fill: endCol }));
    // 기준선 라벨·배지를 가격선 위로 올려 선이 글자를 가로지르지 않게 한다
    { const rt0 = svg.querySelector(".ch-ref-label"); if (rt0) { if (rt0._badge) svg.append(rt0._badge); svg.append(rt0); } }

    // X축 눈금
    if (fixed) {
      for (const [off, lb, anchor0] of spec.ticks) {
        const tx = L + (off / spec.span) * (PR - L) + (spec.zones && lb === "09:00" ? 3 : 0);
        const anchor = spec.zones && lb === "09:00" ? "start" : anchor0;
        const xt = sv("text", { x: tx, y: H - 6, "text-anchor": anchor, fill: "var(--ch-axis)", "font-size": spec.zones ? 9 : 9.5, "data-fpx": 10.5 });
        xt.setAttribute("class", "ch-axis-label");
        xt.textContent = lb;
        svg.append(xt);
      }
    } else {
      const tickCount = curP === "1w" ? Math.min(5, n) : 3;
      for (let k = 0; k < tickCount; k++) {
        const idx = Math.round((k * (n - 1)) / Math.max(1, tickCount - 1));
        const anchor = k === 0 ? "start" : k === tickCount - 1 ? "end" : "middle";
        const xt = sv("text", { x: x(idx), y: H - 6, "text-anchor": anchor, fill: "var(--ch-axis)", "font-size": 9.5, "data-fpx": 10.5 });
        xt.setAttribute("class", "ch-axis-label");
        xt.textContent = ch.labels[idx] || "";
        svg.append(xt);
      }
    }

    // 호버 십자선
    const crossLine = sv("line", { y1: 0, y2: H - B, stroke: "var(--ch-cross)", "stroke-width": 1, "stroke-dasharray": "2 3", "vector-effect": NS, visibility: "hidden" });
    const crossH = sv("line", { class: "ch-cross-h", x1: L, x2: PR, stroke: "var(--ch-cross)", "stroke-width": 1, "stroke-dasharray": "2 3", "vector-effect": NS, visibility: "hidden" });
    const crossGlow = sv("circle", { r: 6, "data-rpx": 6, fill: endCol, opacity: "var(--ch-glow)", visibility: "hidden" });
    const crossDot = sv("circle", { r: 3, "data-rpx": 3, fill: endCol, stroke: "var(--ch-dot-bg)", "stroke-width": 1.2, "vector-effect": NS, visibility: "hidden" });
    svg.append(crossLine, crossH, crossGlow, crossDot);

    const scrub = ev => {
      const rect = svg.getBoundingClientRect();
      const px = ((ev.clientX - rect.left) / rect.width) * W;
      let idx = idxMap[0], best = Infinity;
      for (const i of idxMap) { const dd = Math.abs(x(i) - px); if (dd < best) { best = dd; idx = i; } }
      const hc = splitRef ? (vals[idx] >= refVal ? UP : DN) : strokeCol;
      crossLine.setAttribute("x1", x(idx)); crossLine.setAttribute("x2", x(idx)); crossLine.setAttribute("visibility", "visible");
      crossH.setAttribute("y1", y(vals[idx])); crossH.setAttribute("y2", y(vals[idx])); crossH.setAttribute("visibility", "visible");
      for (const c of [crossDot, crossGlow]) { c.setAttribute("cx", x(idx)); c.setAttribute("cy", y(vals[idx])); c.setAttribute("fill", hc); c.setAttribute("visibility", "visible"); }
      hoverNow = idx;
      updateHeader(ch, idx);
    };
    const clearScrub = () => { hoverNow = -1; crossLine.setAttribute("visibility", "hidden"); crossH.setAttribute("visibility", "hidden"); crossDot.setAttribute("visibility", "hidden"); crossGlow.setAttribute("visibility", "hidden"); updateHeader(ch, -1); };
    svg.addEventListener("pointerdown", e => { svg.setPointerCapture?.(e.pointerId); scrub(e); });
    svg.addEventListener("pointermove", e => { if (e.pointerType === "mouse" || e.buttons) scrub(e); });
    svg.addEventListener("pointerup", clearScrub);
    svg.addEventListener("pointercancel", clearScrub);
    svg.addEventListener("pointerleave", clearScrub);

    chartWrap.append(svg);
    fitPxRadii(svg);
    const fitRefBadge = () => {
      const rt = svg.querySelector(".ch-ref-label"), bg = rt && rt._badge;
      if (!bg) return;
      try {
        const k = svg.viewBox.baseVal.width / (svg.getBoundingClientRect().width || svg.viewBox.baseVal.width);
        // v30: 라벨 아래끝(디센더 포함)과 기준선 사이 간격을 약 3px로 고정
        if (rt._ry != null) {
          rt.setAttribute("y", rt._ry);
          const b0 = rt.getBBox();
          const bottom = b0.y + b0.height;
          rt.setAttribute("y", (rt._ry - 3 * k - (bottom - parseFloat(rt.getAttribute("y")))).toFixed(2));
        }
        const bb = rt.getBBox();
        const px = 3 * k, py = 1.25 * k;
        bg.setAttribute("x", bb.x - px); bg.setAttribute("y", bb.y - py);
        bg.setAttribute("width", bb.width + px * 2); bg.setAttribute("height", bb.height + py * 2);
        bg.setAttribute("rx", 2.5 * k); bg.setAttribute("ry", 2.5 * k);
      } catch (e) {}
    };
    svg._fitText = fitRefBadge;
    requestAnimationFrame(fitRefBadge);
    if (document.fonts?.ready) document.fonts.ready.then(fitRefBadge).catch(() => {});
    if (loading) chartWrap.append(el("div", { class: "m-chart-loading" }, "실시간 갱신 중"));
  }

  function getSnapshotChart(p) {
    const snap = D.liveSnapshot?.tickers?.[h.ticker]?.charts?.[p];
    if (!snap) return null;
    let splitIdx = -1, splitLabels = null;
    if (h.isUsd && p === "pre" && snap.labels) {
      splitIdx = snap.labels.findIndex(l => /^1[89]:|^2[0-3]:/.test(l));
      if (splitIdx > 0) splitLabels = ["주간거래", "프리마켓"];
    } else if (h.isUsd && p === "1d" && snap.labels) {
      splitIdx = snap.labels.findIndex(l => /^0[6-9]:|^10:/.test(l));
      if (splitIdx > 0) splitLabels = ["정규장", "애프터마켓"];
    }
    return { ...snap, splitIdx, splitLabels };
  }

  async function selectPeriod(p) {
    curP = p;
    pbar.replaceChildren(...periods.map(pk => {
      const m = PERIOD_META[pk];
      return el("button", { class: (m.sun ? "sun " : "") + (curP === pk ? "on" : ""), "aria-label": m.sun ? "주간·프리마켓" : null, onclick: () => selectPeriod(pk) }, m.sun ? sunIcon() : m.label);
    }));
    const cached = live.charts[h.ticker + ":" + p] || getSnapshotChart(p);
    renderChart(cached, !cached?.live);
    if (!cached?.live) {
      const fresh = await fetchLiveChart(D, live, h.ticker, h.isUsd, p);
      if (alive) refreshHolding();
      if (alive && curP === p && fresh) renderChart(fresh, false);
      else if (alive && curP === p && cached) renderChart(cached, false);
      else if (alive && shownCh && hoverNow < 0) updateHeader(shownCh, -1);
    }
  }

  const kvRowsNow = () => [
    ["시세 구분", h.marketLabel],
    ["전일대비", el("span", { class: dir(h.dayChgPct) }, pct(h.dayChgPct))],
    ["평균단가", h.avgNum != null ? (h.isUsd ? usd(h.avgNum) : won(h.avgNum)) : (h.extra?.avg || "-")],
    ["보유 수량", (h.extra?.qty || 0).toLocaleString("ko-KR") + "주"],
    ["매입금액", won(h.cost)],
    ["현재금액 (평가금액)", won(h.liveVal)],
    ["손익", el("span", { class: dir(h.livePnl) }, sgn(h.livePnl) + " (" + absPct(h.liveRet) + ")")],
    ["계좌", h.acct],
  ];
  const kvRowsEl = rows => rows.map(([k, v]) => el("div", { class: "mkv-row" }, el("div", { class: "mkv-k" }, k), el("div", { class: "mkv-v" }, v)));
  const mkvEl = el("div", { class: "mkv num" }, kvRowsEl(kvRowsNow()));

  // 최신 live 시세 기준으로 이 종목(같은 티커·계좌)의 계산값을 다시 가져온다
  function refreshHolding() {
    if (!currentData || currentLive !== live) return;
    const V2 = computeView(currentData, currentLive);
    const h2 = V2.holdings.find(x => x.extra?.ticker === h0.extra?.ticker && x.acct === h0.acct && x.name === h0.name)
      || V2.holdings.find(x => x.extra?.ticker === h0.extra?.ticker && x.acct === h0.acct);
    if (!h2) return;
    h = h2; V = V2;
    mkvEl.replaceChildren(...kvRowsEl(kvRowsNow()));
  }
  function syncFromLive() {
    if (!alive) return;
    refreshHolding();
    // 1일/주간·프리 탭에서 해당 종목의 최신 실시간 차트가 있으면 차트·상태 문구도 함께 교체
    const latest = live.charts[h.ticker + ":" + curP];
    if (["pre", "1d"].includes(curP) && latest?.live && latest !== shownCh) { renderChart(latest, false); return; }
    // 호버(십자선) 중이면 호버 표시를 유지하고, 그 외에는 현재 탭 기준으로 상단만 다시 그림
    if (shownCh && hoverNow < 0) updateHeader(shownCh, -1);
  }
  holdingModalSyncs.add(syncFromLive);

  mountFloatingModal(close => [
    el("div", { class: "m-head" },
      el("div", { class: "m-head-l" },
        badgeEl(h.badge, true),
        el("div", {},
          el("div", { class: "m-title" }, h.shortName),
          el("div", { class: "m-sub num" }, [h.ticker, h.exchange, h.extra?.ccy].filter(Boolean).join(" · "))
        )
      ),
      el("button", { class: "m-close", "aria-label": "닫기", onclick: close }, "×")
    ),
    priceRow, chgRow, hlRow, statusEl, hoursEl, chartWrap, pbar,
    mkvEl
  ], () => { alive = false; holdingModalSyncs.delete(syncFromLive); });

  selectPeriod(curP);
}

// ---------- 구성 상세 팝업 (첨부 80c82804 동일 구성 — 종목 클릭 시 차트 팝업으로 전환) ----------
function openGroupModal(group, D, V, live) {
  mountFloatingModal(close => [
    el("div", { class: "m-head" },
      el("div", { class: "m-title" }, group.label),
      el("button", { class: "m-close", "aria-label": "닫기", onclick: close }, "×")
    ),
    el("div", { class: "m-group-sum num" },
      el("span", {}, won(group.val)),
      group.ret != null ? el("span", { class: dir(group.pnl) }, pct(group.ret)) : null
    ),
    el("div", { class: "hlist" },
      group.items.map(item => {
        if (item.isCash) {
          return el("div", { class: "hrow", style: "cursor:default" },
            el("div", { class: "l" },
              badgeEl({ bg: item.bg, fg: "#eff2f8", mark: item.mark, kind: "mono" }),
              el("div", { class: "info" },
                el("div", { class: "nm" }, item.nm),
                el("div", { class: "qty num" }, item.sub)
              )
            ),
            el("div", { class: "r num" }, el("div", { class: "v" }, won(item.val)))
          );
        }
        const h = item;
        return el("div", {
          class: "hrow",
          onclick: () => { close(); openHoldingModal(h, D, V, live); },
        },
          el("div", { class: "l" },
            badgeEl(h.badge),
            el("div", { class: "info" },
              el("div", { class: "nm" }, h.shortName),
              el("div", { class: "qty num" }, (h.extra?.qty || 0).toLocaleString("ko-KR") + "주")
            )
          ),
          el("div", { class: "r num" },
            el("div", { class: "v" }, won(h.liveVal)),
            el("div", { class: "p " + dir(h.livePnl) }, sgn(h.livePnl) + " (" + absPct(h.liveRet) + ")"),
            el("div", { class: "d " + dir(h.dayChgPct) }, "전일 " + sgn(h.dayChgKrw) + " (" + pct(h.dayChgPct) + ")")
          )
        );
      })
    )
  ]);
}

// ---------- 1. 요약 카드 ----------

// ---------- 요약 카드 하단 총자산 추이 (PC·모바일 공통, 기간 선택) ----------
let miniRange = "3m"; // "1w" | "1m" | "3m" | "6m" | "all"
const MINI_RANGES = [["1w", "1주"], ["1m", "1개월"], ["3m", "3개월"], ["6m", "6개월"], ["all", "전체"]];
function summaryMiniTrendEl(D, V) {
  const box = el("div", { class: "sc-mini num" });
  const md = dt => Number(dt.slice(5, 7)) + "/" + Number(dt.slice(8, 10));
  const isoShift = (dt, days) => {
    const d = new Date(Date.UTC(+dt.slice(0, 4), +dt.slice(5, 7) - 1, +dt.slice(8, 10)) + days * 86400000);
    return d.toISOString().slice(0, 10);
  };

  function sliceRange(all) {
    if (miniRange === "all") return all.slice();
    if (miniRange === "1w") {
      // 최근 7일(달력 기준) 안의 일별 기록. 기록이 2개 미만이면 최근 5거래일로 보완.
      const from = isoShift(all[all.length - 1].dt, -6);
      let pts = all.filter(p => p.dt >= from);
      if (pts.length < 2) pts = all.slice(-5);
      return pts;
    }
    const maxDays = { "1m": 22, "3m": 65, "6m": 130 }[miniRange] || 65;
    return all.slice(-maxDays);
  }

  function draw() {
    const all = buildTrendPoints(D, V).filter(p => p && p.dt && Number.isFinite(+p.ev) && Number.isFinite(+p.cost));
    const label = (MINI_RANGES.find(r => r[0] === miniRange) || MINI_RANGES[2])[1];
    const bar = el("div", { class: "sc-mini-pbar", role: "tablist" },
      MINI_RANGES.map(([k, lb]) => el("button", {
        type: "button", class: miniRange === k ? "on" : "", "aria-pressed": miniRange === k ? "true" : "false",
        onclick: () => { if (miniRange !== k) { miniRange = k; draw(); } }
      }, lb))
    );
    if (!all.length) {
      box.replaceChildren(el("div", { class: "sc-mini-head" }, el("div", { class: "sc-mini-t" }, el("span", { class: "tr-dot ev" }), "총자산 추이")), bar);
      return;
    }
    const pts = sliceRange(all);
    const n = pts.length;
    const first = pts[0], last = pts[n - 1];
    const diff = last.ev - first.ev;
    const dpct = first.ev ? (diff / first.ev) * 100 : 0;
    const rangeTxt = miniRange === "all" ? "전체" : "최근 " + label;

    const W = 600, H = 190, L = 8, R = 8, T = 14, B = 26;
    const evs = pts.map(p => +p.ev), costs = pts.map(p => +p.cost);
    const minV = Math.min(...evs, ...costs), maxV = Math.max(...evs, ...costs);
    const pad = (maxV - minV) * 0.14 || (maxV * 0.02) || 1e7;
    const lo = minV - pad, hi = maxV + pad;
    const x = i => n > 1 ? L + (i * (W - L - R)) / (n - 1) : W / 2;
    const y = v => { const yy = T + (1 - (v - lo) / (hi - lo || 1)) * (H - T - B); return Number.isFinite(yy) ? yy : H / 2; };

    // v31: 왼쪽 금액(Y축) 눈금 — 보기 좋은 간격으로 3~4개
    const yticks = (() => {
      const span = hi - lo;
      if (!(span > 0)) return [];
      const raw = span / 4;
      const p10 = Math.pow(10, Math.floor(Math.log10(raw)));
      let step = 10 * p10;
      const mults = [1, 2, 2.5, 5, 10];
      let mi = mults.findIndex(m => m * p10 >= raw * 0.999); if (mi < 0) mi = mults.length - 1;
      const ticksFor = st => { const o = []; for (let v = Math.ceil(lo / st - 1e-9) * st; v <= hi + st * 1e-9 && o.length < 8; v += st) o.push(Math.round(v)); return o; };
      let out = ticksFor(mults[mi] * p10);
      // 눈금이 3개 미만이면 한 단계 작은 간격으로 (최대 5개)
      while (out.length < 3 && mi > 0) { mi--; const t = ticksFor(mults[mi] * p10); if (t.length > 5) break; out = t; }
      return out;
    })();
    const yfmt = (() => {
      const unit = Math.max(...yticks.map(Math.abs), 0) >= 1e8 ? 1e8 : 1e4;
      for (const d of [0, 1, 2]) {
        const ls = yticks.map(v => (v / unit).toFixed(d));
        if (new Set(ls).size === ls.length) return v => (v / unit).toFixed(d) + (unit === 1e8 ? "억" : "만");
      }
      return v => (v / unit).toFixed(2) + (unit === 1e8 ? "억" : "만");
    })();

    const svg = sv("svg", { viewBox: "0 0 " + W + " " + H, preserveAspectRatio: "none", class: "sc-mini-svg" });
    const defs = sv("defs");
    const g = sv("linearGradient", { id: "scmini_g", x1: 0, y1: 0, x2: 0, y2: 1 });
    g.append(sv("stop", { offset: "0%", "stop-color": "#ebc258", style: "stop-opacity:var(--tr-g0)" }), sv("stop", { offset: "50%", "stop-color": "#ebc258", style: "stop-opacity:var(--tr-g1)" }), sv("stop", { offset: "100%", "stop-color": "#ebc258", "stop-opacity": "0" }));
    defs.append(g); svg.append(defs);
    if (yticks.length) {
      for (const v of yticks) { const yy = y(v); svg.append(sv("line", { x1: L, x2: W - R, y1: yy.toFixed(1), y2: yy.toFixed(1), stroke: "var(--ch-grid)", "stroke-width": 1, "stroke-dasharray": "2 3", "vector-effect": "non-scaling-stroke" })); }
    } else {
      for (const yy of [T, H - B]) svg.append(sv("line", { x1: L, x2: W - R, y1: yy, y2: yy, stroke: "var(--ch-grid)", "stroke-width": 1, "stroke-dasharray": "2 3", "vector-effect": "non-scaling-stroke" }));
    }
    const f1 = v => v.toFixed(1);
    const coD = pts.map((p, i) => (i ? "L" : "M") + f1(x(i)) + " " + f1(y(p.cost))).join(" ");
    const evD = pts.map((p, i) => (i ? "L" : "M") + f1(x(i)) + " " + f1(y(p.ev))).join(" ");
    if (n > 1) {
      svg.append(sv("path", { d: evD + " L" + f1(x(n - 1)) + " " + (H - B) + " L" + f1(x(0)) + " " + (H - B) + " Z", fill: "url(#scmini_g)" }));
      svg.append(sv("path", { d: coD, fill: "none", stroke: "#8d97ab", "stroke-width": 0.95, "stroke-linejoin": "round", "vector-effect": "non-scaling-stroke" }));
      svg.append(sv("path", { d: evD, fill: "none", stroke: "#ebc258", "stroke-width": 1.2, "stroke-linejoin": "round", "stroke-linecap": "round", "vector-effect": "non-scaling-stroke" }));
    } else {
      svg.append(sv("circle", { cx: x(0), cy: y(first.cost), r: 4, fill: "#8d97ab" }));
    }
    const vline = sv("line", { y1: T, y2: H - B, stroke: "var(--ch-vline)", "stroke-width": 1, "stroke-dasharray": "2 2", "vector-effect": "non-scaling-stroke" });
    svg.append(vline);
    // v26: 끝점은 SVG 밖 HTML 점으로 그려 가로 늘림(preserveAspectRatio none) 왜곡 없이 작고 동그랗게
    const pctX0 = i => (x(i) / W) * 100;
    const endGlow = el("div", { class: "sc-mini-end sc-mini-end-glow" });
    const endDot = el("div", { class: "sc-mini-end sc-mini-end-dot" });
    for (const e of [endGlow, endDot]) { e.style.left = pctX0(n - 1) + "%"; e.style.top = (y(last.ev) / H) * 100 + "%"; }

    const tip = el("div", { class: "sc-mini-tip num" });
    const dot = el("div", { class: "sc-mini-dot" });
    const plot = el("div", { class: "sc-mini-plot" }, svg, endGlow, endDot, dot, tip);
    // v31: Y축 라벨은 HTML로 그려 SVG 확대와 무관하게 X축 날짜와 같은 크기로 보이게 한다
    const yax = el("div", { class: "sc-mini-y", "aria-hidden": "true" }, ...yticks.map(v => el("span", { style: "top:" + ((y(v) / H) * 100).toFixed(2) + "%" }, yfmt(v))));
    const prow = el("div", { class: "sc-mini-prow" }, yax, plot);
    const pctX = i => (x(i) / W) * 100;

    function place(i, showTip) {
      const px = pctX(i);
      vline.setAttribute("x1", f1(x(i))); vline.setAttribute("x2", f1(x(i)));
      vline.style.display = showTip ? "" : "none";
      dot.style.display = showTip ? "" : "none";
      dot.style.left = px + "%";
      dot.style.top = (y(pts[i].ev) / H) * 100 + "%";
      if (!showTip) { tip.style.display = "none"; return; }
      const p = pts[i];
      const gi = all.indexOf(p);
      const prev = gi > 0 ? all[gi - 1] : null;
      const dd = prev ? p.ev - prev.ev : null;
      tip.replaceChildren(
        el("b", {}, Number(p.dt.slice(5, 7)) + "월 " + Number(p.dt.slice(8, 10)) + "일"),
        el("span", {}, "총자산 " + won(p.ev)),
        dd != null ? el("span", { class: dir(dd) }, "전일 대비 " + sgn(dd)) : null
      );
      tip.style.display = "block";
      tip.style.left = Math.max(0, Math.min(100, px)) + "%";
      tip.style.transform = px < 18 ? "translateX(0)" : px > 82 ? "translateX(-100%)" : "translateX(-50%)";
    }
    place(n - 1, false);
    vline.style.display = "none";

    const pick = ev => {
      const r = svg.getBoundingClientRect();
      if (!r.width) return;
      const rel = ((ev.clientX - r.left) / r.width) * W;
      const i = n > 1 ? Math.max(0, Math.min(n - 1, Math.round(((rel - L) / (W - L - R)) * (n - 1)))) : 0;
      place(i, true);
    };
    let touching = false;
    svg.addEventListener("pointerdown", e => { touching = e.pointerType !== "mouse"; try { svg.setPointerCapture(e.pointerId); } catch {} pick(e); });
    svg.addEventListener("pointermove", e => { if (e.pointerType === "mouse" || touching) pick(e); });
    const endTouch = () => { touching = false; }; // 터치 후에도 선택 날짜 표시 유지
    svg.addEventListener("pointerup", endTouch);
    svg.addEventListener("pointercancel", endTouch);
    svg.addEventListener("pointerleave", e => { if (e.pointerType === "mouse") place(n - 1, false); });

    // X축 날짜 라벨: 시작·중간·끝 (포인트가 적으면 겹치지 않게 시작·끝만)
    const labels = [];
    if (n === 1) labels.push(el("span", { class: "mid", style: "left:" + pctX(0) + "%" }, md(first.dt)));
    else {
      labels.push(el("span", { style: "left:" + pctX(0) + "%" }, md(first.dt)));
      if (n >= 4) { const mid = Math.round((n - 1) / 2); labels.push(el("span", { class: "mid", style: "left:" + pctX(mid) + "%" }, md(pts[mid].dt))); }
      labels.push(el("span", { class: "end", style: "left:" + pctX(n - 1) + "%" }, md(last.dt)));
    }
    const axis = el("div", { class: "sc-mini-x" }, ...labels);

    const changeTxt = n > 1
      ? md(first.dt) + " 대비 " + sgn(diff) + " (" + pct(dpct) + ")"
      : md(first.dt) + " 총자산 " + won(first.ev);

    box.replaceChildren(
      el("div", { class: "sc-mini-head" },
        el("div", { class: "sc-mini-t" }, el("span", { class: "tr-dot ev" }), "총자산 추이", el("small", {}, rangeTxt)),
        el("div", { class: "sc-mini-d " + (n > 1 ? dir(diff) : "") }, changeTxt)
      ),
      prow,
      axis,
      el("div", { class: "sc-mini-legend" },
        el("span", {}, el("i", { class: "ev" }), "평가금"),
        el("span", {}, el("i", { class: "co" }), "원금"),
        el("span", { class: "rng" }, "최고 " + shortEok(Math.max(...evs)) + " · 최저 " + shortEok(Math.min(...evs)))
      ),
      bar
    );
  }
  draw();
  return box;
}

function summaryCardView(V, D) {
  const ratio = V.collateralRatio;
  const amt = n => Math.round(n).toLocaleString("ko-KR");
  return el("section", { class: "card sum-card" },
    el("div", { class: "sc-label" }, "총자산 (대출 차감 전)"),
    el("div", { class: "sc-total num" }, amt(V.total), el("span", { class: "sc-unit" }, "원")),
    el("div", { class: "sc-line num" }, "총손익", el("b", { class: dir(V.pnlTotal) }, sgn(V.pnlTotal) + " (" + pct(V.pnlPct) + ")")),
    el("div", { class: "sc-line num" }, "전일 대비", el("b", { class: dir(V.dayDelta) }, sgn(V.dayDelta) + " (" + pct(V.deltaPct) + ")")),
    el("div", { class: "sc-div" }),
    el("div", { class: "sc-grid num" },
      el("div", { class: "sc-cell" }, el("div", { class: "sc-k" }, "매입금액"), el("div", { class: "sc-v" }, won(V.costTotal))),
      el("div", { class: "sc-cell" }, el("div", { class: "sc-k" }, "주식담보대출"), el("div", { class: "sc-v" }, won(V.loan))),
      el("div", { class: "sc-cell" }, el("div", { class: "sc-k" }, "순자산"), el("div", { class: "sc-v" }, won(V.netAsset))),
      ratio != null ? el("div", { class: "sc-cell" }, el("div", { class: "sc-k" }, "담보비율 (NH 일반)"), el("div", { class: "sc-v" }, ratio.toFixed(2) + "%")) : null
    ),
    D ? summaryMiniTrendEl(D, V) : null
  );
}

// ---------- 2. 추이 탭 (첨부 4edf9561 & f9c07c18) ----------
let trMode = "daily"; // "monthly" | "daily"
let trRange = "1m";   // "1m" | "3m" | "6m" | "all"
let trSelIdx = -1;

function buildTrendPoints(D, V) {
  const base = Array.isArray(D.trendDaily) ? D.trendDaily.map(x => ({ ...x })) : [];
  const todayIso = fmtKstISO(Date.now());
  const last = base[base.length - 1];
  if (!last || last.dt < todayIso) {
    base.push({ dt: todayIso, ev: Math.round(V.total), cost: Math.round(V.costTotal) });
  } else {
    last.ev = Math.round(V.total);
    last.cost = Math.round(V.costTotal);
  }
  return base;
}

// PC 전용 추이 표 (모바일에서는 CSS로 숨김). 최근 항목이 위로 오게 표시.
function trendTableEl(pts) {
  const rows = pts.map((p, i) => ({ p, i })).slice(-14).reverse();
  const label = trMode === "monthly" ? "월" : "일자";
  return el("div", { class: "tr-table-wrap num" },
    el("table", { class: "tr-table" },
      el("thead", {}, el("tr", {}, [label, "평가금", "원금", "손익", "수익률", "전기 대비"].map((t, k) => el("th", { class: k ? "r" : "" }, t)))),
      el("tbody", {}, rows.map(({ p, i }) => {
        const pnl = p.ev - p.cost;
        const ret = p.cost ? (pnl / p.cost) * 100 : 0;
        const prev = i > 0 ? pts[i - 1] : null;
        const dd = prev ? p.ev - prev.ev : null;
        const dp = prev && prev.ev ? (dd / prev.ev) * 100 : null;
        const nm = trMode === "monthly" ? p.key.slice(0, 4) + "." + p.key.slice(5, 7) : p.key.slice(5).replace("-", "/");
        return el("tr", { class: i === trSelIdx ? "sel" : "", onclick: () => { trSelIdx = i; if (redrawTrend) redrawTrend(); } },
          el("td", {}, nm),
          el("td", { class: "r" }, won(p.ev)),
          el("td", { class: "r" }, won(p.cost)),
          el("td", { class: "r " + dir(pnl) }, sgn(pnl)),
          el("td", { class: "r " + dir(pnl) }, pct(ret)),
          el("td", { class: "r " + (dd == null ? "flat" : dir(dd)) }, dd == null ? "-" : sgn(dd) + " (" + pct(dp) + ")")
        );
      }))
    )
  );
}
let redrawTrend = null;

function trendTabView(D, V, live) {
  const allDaily = buildTrendPoints(D, V);
  const wrap = el("div", { class: "trend-sec" });
  const card = el("div", { class: "card" });
  wrap.append(card);

  const secTitle = () => el("h2", { class: "sec-title" }, "자산 추이");

  function getSeries() {
    if (trMode === "monthly") {
      const byM = new Map();
      for (const m of (Array.isArray(D.trendMonthly) ? D.trendMonthly : [])) byM.set(m.ym, { dt: m.ym + "-01", ev: m.ev, cost: m.cost });
      for (const p of allDaily) byM.set(p.dt.slice(0, 7), p); // 일별 기록의 월 마지막 값(최신 월은 실시간) 우선
      const months = [...byM.entries()].map(([ym, p]) => {
        const mNum = Number(ym.slice(5, 7));
        return { key: ym, title: mNum + "월 투자", xLab: String(mNum), compName: mNum + "월", ev: p.ev, cost: p.cost };
      });
      // 기간 선택 바: 1개월=최근 2개월(비교 가능), 3개월=최근 4개월, 6개월=최근 7개월, 전체=전체
      const maxM = { "1m": 2, "3m": 4, "6m": 7, all: 9999 }[trRange] || 9999;
      return months.slice(-maxM);
    }
    const maxDays = { "1m": 22, "3m": 65, "6m": 130, all: 9999 }[trRange] || 22;
    const sliced = allDaily.slice(-maxDays);
    return sliced.map(p => {
      const m = Number(p.dt.slice(5, 7)), day = Number(p.dt.slice(8, 10));
      return { key: p.dt, title: m + "월 " + day + "일 투자", xLab: m + "/" + day, compName: m + "월 " + day + "일", ev: p.ev, cost: p.cost };
    });
  }

  function draw() {
    const pts = getSeries();
    if (!pts.length) { card.replaceChildren(secTitle(), el("div", { style: "color:var(--tx3);text-align:center;padding:30px" }, "추이 데이터 없음")); return; }
    if (trSelIdx < 0 || trSelIdx >= pts.length) trSelIdx = pts.length - 1;
    const cur = pts[trSelIdx];
    const prev = trSelIdx > 0 ? pts[trSelIdx - 1] : null;

    const evDiff = prev ? cur.ev - prev.ev : 0;
    const evPct = prev && prev.ev ? (evDiff / prev.ev) * 100 : 0;
    const coDiff = prev ? cur.cost - prev.cost : 0;
    const coPct = prev && prev.cost ? (coDiff / prev.cost) * 100 : 0;

    // Dual-line SVG Chart
    const W = 360, H = 185, L = 40, R = 14, T = 14, B = 28;
    const n = pts.length;
    const allV = pts.flatMap(p => [p.ev, p.cost]);
    const minV = Math.min(...allV), maxV = Math.max(...allV);
    const pad = (maxV - minV) * 0.12 || (maxV * 0.02) || 1e7;
    const lo = minV - pad, hi = maxV + pad;
    const x = i => L + (n === 1 ? (W - L - R) / 2 : (i * (W - L - R)) / (n - 1));
    const y = v => T + (1 - (v - lo) / (hi - lo || 1)) * (H - T - B);

    const svg = sv("svg", { viewBox: "0 0 " + W + " " + H });
    const defs = sv("defs");
    const g = sv("linearGradient", { id: "trg", x1: 0, y1: 0, x2: 0, y2: 1 });
    g.append(sv("stop", { offset: "0%", "stop-color": "#ebc258", style: "stop-opacity:var(--tr-g0)" }), sv("stop", { offset: "50%", "stop-color": "#ebc258", style: "stop-opacity:var(--tr-g1)" }), sv("stop", { offset: "100%", "stop-color": "#ebc258", "stop-opacity": "0" }));
    defs.append(g); svg.append(defs);

    // Top/bottom gridlines + Y labels
    for (const [yy, txt, sub] of [[T, shortEok(hi), "(원)"], [H - B, shortEok(lo), null]]) {
      svg.append(sv("line", { x1: L, x2: W - R, y1: yy, y2: yy, stroke: "var(--ch-grid2)", "stroke-width": 1, "stroke-dasharray": "2 2" }));
      const t = sv("text", { x: L - 6, y: yy + 3, "text-anchor": "end", fill: "var(--ch-ytx)", "font-size": 9 });
      t.textContent = txt; svg.append(t);
      if (sub) {
        const ts = sv("text", { x: L - 6, y: yy + 13, "text-anchor": "end", fill: "var(--ch-ytx2)", "font-size": 8 });
        ts.textContent = sub; svg.append(ts);
      }
    }

    // Paths
    const coD = pts.map((p, i) => (i ? "L" : "M") + x(i).toFixed(1) + " " + y(p.cost).toFixed(1)).join(" ");
    const evD = pts.map((p, i) => (i ? "L" : "M") + x(i).toFixed(1) + " " + y(p.ev).toFixed(1)).join(" ");
    if (n > 1) {
      svg.append(sv("path", { d: evD + " L" + x(n - 1).toFixed(1) + " " + (H - B) + " L" + x(0).toFixed(1) + " " + (H - B) + " Z", fill: "url(#trg)" }));
      svg.append(sv("path", { d: coD, fill: "none", stroke: "#8d97ab", "stroke-width": 0.95, "stroke-linejoin": "round", "stroke-linecap": "round", "vector-effect": NS }));
      svg.append(sv("path", { d: evD, fill: "none", stroke: "#ebc258", "stroke-width": 1.2, "stroke-linejoin": "round", "stroke-linecap": "round", "vector-effect": NS }));
    }

    // Selected vertical dashed line + circles
    const sx = x(trSelIdx);
    svg.append(sv("line", { x1: sx, x2: sx, y1: T, y2: H - B, stroke: "var(--ch-ref)", "stroke-width": 1, "stroke-dasharray": "2 2" }));
    if (n === 1) {
      svg.append(sv("circle", { cx: x(0), cy: y(pts[0].cost), r: 2.6, "data-rpx": 2.6, fill: "var(--ch-pt-bg)", stroke: "#9aa4b8", "stroke-width": 1.4, "vector-effect": NS }));
      svg.append(sv("circle", { cx: x(0), cy: y(pts[0].ev), r: 3, "data-rpx": 3, fill: "var(--ch-pt-bg)", stroke: "#ebc258", "stroke-width": 1.5, "vector-effect": NS }));
    }
    svg.append(sv("circle", { cx: sx, cy: y(cur.cost), r: 2.6, "data-rpx": 2.6, fill: "var(--ch-pt-bg)", stroke: "#9aa4b8", "stroke-width": 1.4, "vector-effect": NS }));
    svg.append(sv("circle", { cx: sx, cy: y(cur.ev), r: 6.2, "data-rpx": 6.2, fill: "#ebc258", opacity: "var(--ch-glow)" }));
    svg.append(sv("circle", { cx: sx, cy: y(cur.ev), r: 3, "data-rpx": 3, fill: "#ebc258", stroke: "var(--ch-pt-bg)", "stroke-width": 1.5, "vector-effect": NS }));

    // X-axis ticks + active white pill
    const maxTicks = trMode === "monthly" ? n : Math.min(6, n);
    const tickSet = new Set();
    for (let k = 0; k < maxTicks; k++) tickSet.add(Math.round((k * (n - 1)) / Math.max(1, maxTicks - 1)));
    tickSet.add(trSelIdx);
    for (const idx of tickSet) {
      const tx = x(idx);
      if (idx === trSelIdx) {
        const lbl = pts[idx].xLab;
        const pw = Math.max(22, lbl.length * 6.5 + 10);
        const rx = Math.max(L, Math.min(W - R - pw, tx - pw / 2));
        svg.append(sv("rect", { x: rx, y: H - 20, width: pw, height: 16, rx: 8, fill: "var(--ch-pill)" }));
        const t = sv("text", { x: rx + pw / 2, y: H - 9, "text-anchor": "middle", fill: "var(--ch-pill-tx)", "font-size": 9, "font-weight": 800 });
        t.textContent = lbl; svg.append(t);
      } else {
        // Avoid overlapping active pill
        if (Math.abs(tx - sx) < 26) continue;
        const t = sv("text", { x: tx, y: H - 9, "text-anchor": "middle", fill: "var(--ch-axis)", "font-size": 9 });
        t.textContent = pts[idx].xLab; svg.append(t);
      }
    }

    const pick = ev => {
      const rect = svg.getBoundingClientRect();
      const px = ((ev.clientX - rect.left) / rect.width) * W;
      const ni = Math.max(0, Math.min(n - 1, Math.round(((px - L) / Math.max(1, W - L - R)) * (n - 1))));
      if (ni !== trSelIdx) { trSelIdx = ni; draw(); }
    };
    svg.addEventListener("pointerdown", e => { svg.setPointerCapture?.(e.pointerId); pick(e); });
    svg.addEventListener("pointermove", e => { if (e.buttons || e.pointerType === "touch") pick(e); });

    fitPxRadii(svg);
    const chartBox = el("div", { class: "tr-chart-wrap" }, svg);

    card.replaceChildren(
      secTitle(),
      el("div", { class: "tr-head" },
        el("div", { class: "tr-nav" },
          el("button", { disabled: trSelIdx <= 0, "aria-label": "이전", onclick: () => { if (trSelIdx > 0) { trSelIdx--; draw(); } } }, "‹"),
          el("span", { class: "tr-title" }, cur.title),
          el("button", { disabled: trSelIdx >= n - 1, "aria-label": "다음", onclick: () => { if (trSelIdx < n - 1) { trSelIdx++; draw(); } } }, "›")
        ),
        el("div", { class: "seg-pill" },
          [["monthly", "월"], ["daily", "일"]].map(([k, lb]) =>
            el("button", { class: trMode === k ? "on" : "", onclick: () => { trMode = k; trSelIdx = -1; draw(); } }, lb)
          )
        )
      ),
      el("div", { class: "tr-metrics" },
      el("div", { class: "tr-metric num" },
        el("div", { class: "tr-ml" }, el("span", { class: "tr-dot ev" }), "평가금"),
        el("div", { class: "tr-mr" },
          el("div", { class: "tr-mv" }, won(cur.ev)),
          prev ? el("div", { class: "tr-md " + dir(evDiff) }, prev.compName + "보다 " + sgn(evDiff) + "(" + pct(evPct) + ")") : null
        )
      ),
      el("div", { class: "tr-metric num" },
        el("div", { class: "tr-ml" }, el("span", { class: "tr-dot co" }), "원금"),
        el("div", { class: "tr-mr" },
          el("div", { class: "tr-mv" }, won(cur.cost)),
          prev ? el("div", { class: "tr-md " + dir(coDiff) }, prev.compName + "보다 " + sgn(coDiff) + "(" + pct(coPct) + ")") : null
        )
      )
      ),
      chartBox,
      trendTableEl(pts),
      el("div", { class: "tr-pbar" },
        [["1m", "1개월"], ["3m", "3개월"], ["6m", "6개월"], ["all", "전체"]].map(([k, lb]) =>
          el("button", { class: trRange === k ? "on" : "", onclick: () => { trRange = k; trSelIdx = -1; draw(); } }, lb)
        )
      )
    );
  }

  redrawTrend = draw;
  draw();
  return wrap;
}

// PC 전용 도넛 (모바일에서는 CSS로 숨김)
function donutEl(groups) {
  const size = 168, cx = size / 2, cy = size / 2, rO = 80, rI = 54;
  const svg = sv("svg", { viewBox: "0 0 " + size + " " + size, class: "donut-svg", "aria-hidden": "true" });
  const tot = groups.reduce((a, g) => a + Math.max(0, g.w), 0) || 1;
  let a0 = -Math.PI / 2;
  const gap = groups.length > 1 ? 0.025 : 0;
  for (const g of groups) {
    const frac = Math.max(0, g.w) / tot;
    const a1 = a0 + frac * Math.PI * 2;
    if (frac > 0) {
      const s0 = a0 + gap / 2, s1 = Math.max(s0, a1 - gap / 2);
      const big = s1 - s0 > Math.PI ? 1 : 0;
      const p = (r, a) => (cx + r * Math.cos(a)).toFixed(2) + " " + (cy + r * Math.sin(a)).toFixed(2);
      if (frac >= 0.9999) {
        svg.append(sv("circle", { cx, cy, r: (rO + rI) / 2, fill: "none", stroke: g.color, "stroke-width": rO - rI }));
      } else {
        const d = "M" + p(rO, s0) + " A" + rO + " " + rO + " 0 " + big + " 1 " + p(rO, s1) + " L" + p(rI, s1) + " A" + rI + " " + rI + " 0 " + big + " 0 " + p(rI, s0) + " Z";
        svg.append(sv("path", { d, fill: g.color }));
      }
    }
    a0 = a1;
  }
  const t1 = sv("text", { x: cx, y: cy - 4, "text-anchor": "middle", fill: "var(--donut-k)", "font-size": 12 }); t1.textContent = "구성";
  const t2 = sv("text", { x: cx, y: cy + 16, "text-anchor": "middle", fill: "var(--donut-v)", "font-size": 17 }); t2.textContent = groups.length + "개";
  svg.append(t1, t2);
  return el("div", { class: "donut-wrap" }, svg,
    el("div", { class: "donut-legend num" }, groups.map(g =>
      el("div", { class: "dl-row" }, el("span", { class: "dl-dot", style: "background:" + g.color }), el("span", { class: "dl-nm" }, g.label), el("span", { class: "dl-wt" }, g.w.toFixed(1) + "%"))
    ))
  );
}

// ---------- 3. 구성 탭 (첨부 9e2e6bb8 & 80c82804) ----------
let mixMode = "cat"; // "cat" | "acct"
const MIX_COLS = ["#5b8def", "#49b97e", "#9d68e8", "#9aa3b5", "#f5b84a", "#ff7aa8"];

function mixTabView(D, V, live) {
  const wrap = el("div", { class: "mix-sec" });
  const card = el("div", { class: "card" });
  wrap.append(card);

  function buildGroups() {
    const cashItems = [
      { isCash: true, nm: "원화 현금", sub: "KRW 예수금·CMA", val: V.cashKrw, mark: "₩", bg: "#20304f" },
      { isCash: true, nm: "외화 현금", sub: V.cashUsd != null ? usd(V.cashUsd) + " · 환율 " + Math.round(V.fx).toLocaleString("ko-KR") + "원" : "USD 예수금", val: V.cashUsdKrw, mark: "$", bg: "#1c3b34" },
    ];
    if (mixMode === "cat") {
      const defs = [
        ["해외주식", V.holdings.filter(h => h.cat === "us"), "#5b8def"],
        ["국내주식", V.holdings.filter(h => h.cat === "kr"), "#f27d3b"],
        ["ETF", V.holdings.filter(h => h.cat === "etf"), "#1fb58a"],
      ];
      const out = defs.map(([label, items, color]) => {
        const val = items.reduce((a, h) => a + h.liveVal, 0);
        const cost = items.reduce((a, h) => a + h.cost, 0);
        const pnl = val - cost;
        const ret = cost > 0 ? (pnl / cost) * 100 : 0;
        const day = items.reduce((a, h) => a + h.dayChgKrw, 0);
        const dayPct = (val - day) > 0 ? (day / (val - day)) * 100 : 0;
        return { label, color, val, pnl, ret, day, dayPct, w: V.total ? (val / V.total) * 100 : 0, items };
      }).filter(g => g.val > 0);
      out.push({
        label: "현금성자산", color: "#e0a21a", val: V.cashTotal,
        pnl: 0, ret: 0, day: 0, dayPct: 0,
        w: V.total ? (V.cashTotal / V.total) * 100 : 0,
        items: cashItems,
      });
      return out;
    }

    // 계좌별 그룹
    const byAcct = new Map();
    for (const h of V.holdings) {
      if (!byAcct.has(h.acct)) byAcct.set(h.acct, []);
      byAcct.get(h.acct).push(h);
    }
    const groups = [...byAcct.entries()].map(([acct, items], idx) => {
      const val = items.reduce((a, h) => a + h.liveVal, 0);
      const cost = items.reduce((a, h) => a + h.cost, 0);
      const pnl = val - cost;
      const ret = cost > 0 ? (pnl / cost) * 100 : 0;
      const day = items.reduce((a, h) => a + h.dayChgKrw, 0);
      const dayPct = (val - day) > 0 ? (day / (val - day)) * 100 : 0;
      return { label: acct, color: MIX_COLS[idx % MIX_COLS.length], val, pnl, ret, day, dayPct, w: V.total ? (val / V.total) * 100 : 0, items };
    }).sort((a, b) => b.val - a.val);
    if (V.cashTotal > 0) {
      groups.push({
        label: "현금성자산", color: "#9aa3b5", val: V.cashTotal,
        pnl: 0, ret: 0, day: 0, dayPct: 0,
        w: V.total ? (V.cashTotal / V.total) * 100 : 0,
        items: cashItems,
      });
    }
    return groups;
  }

  function draw() {
    const groups = buildGroups();
    card.classList.add("mix-card");
    card.replaceChildren(
      el("div", { class: "mix-head num" },
        el("h2", {}, "총 투자 자산"),
        el("div", { class: "mix-tot" }, "총 평가액", el("b", {}, won(V.total)))
      ),
      el("div", { class: "seg-full" },
        [["cat", "항목"], ["acct", "계좌"]].map(([k, lb]) =>
          el("button", { class: mixMode === k ? "on" : "", onclick: () => { mixMode = k; draw(); } }, lb)
        )
      ),
      el("div", { class: "sbar" },
        groups.map(g => el("div", { class: "sbar-seg", style: "width:" + g.w.toFixed(2) + "%;background:" + g.color }))
      ),
      donutEl(groups),
      el("div", { class: "mix-rows" },
        groups.map(g =>
          el("div", { class: "mix-row", onclick: () => openGroupModal(g, D, V, live) },
            el("div", { class: "mix-row-l" },
              el("div", { class: "mix-bar", style: "background:" + g.color }),
              el("div", {},
                el("div", { class: "mix-nm" }, g.label),
                el("div", { class: "mix-wt num" }, g.w.toFixed(1) + "%")
              )
            ),
            el("div", { class: "mix-row-r num" },
              el("div", {},
                el("div", { class: "mix-val" }, won(g.val)),
                el("div", { class: "mix-pnl " + dir(g.pnl) }, sgn(g.pnl) + " (" + absPct(g.ret) + ")"),
                el("div", { class: "mix-day " + dir(g.day) }, "전일 " + sgn(g.day) + " (" + pct(g.dayPct) + ")")
              ),
              el("span", { class: "mix-chev" }, "›")
            )
          )
        )
      )
    );
  }

  draw();
  return wrap;
}

// ---------- 4. 종목 탭 (첨부 4dea13e9) ----------
let hFilter = "all"; // 하위 호환용
const hSel = new Set(); // 다중 선택: 비어 있으면 전체, 아니면 kr/us/etf/cash 중 선택 항목
const HCATS = ["kr", "us", "etf", "cash"];
const isAllSel = () => hSel.size === 0;
const selHas = k => hSel.size === 0 || hSel.has(k);
function toggleFilter(k) {
  if (k === "all") { hSel.clear(); return; }
  if (hSel.has(k)) hSel.delete(k); else hSel.add(k);
  if (hSel.size === 0 || hSel.size === HCATS.length) hSel.clear(); // 0개 또는 4개 모두 선택 → 전체
}
let showUnitPx = false;
let showUsd = false;

function holdingsTabView(D, V, live) {
  const card = el("div", { class: "card hold-sec" });
  const filters = [["all", "전체"], ["kr", "국내주식"], ["us", "해외주식"], ["etf", "ETF"], ["cash", "현금성자산"]];
  const fpills = el("div", { class: "fpills" });
  const body = el("div", {});
  const sumBox = el("div", { class: "sum-box num" });

  // 선택된 필터의 종목만 합산한다.
  // 선택된 필터(다중 선택이면 합집합)의 종목만 합산한다.
  function filterSummary() {
    const names = { kr: "국내주식", us: "해외주식", etf: "ETF", cash: "현금성자산" };
    if (isAllSel()) return { label: "전체 합계", val: V.total, pnl: V.pnlTotal, ret: V.pnlPct, day: V.dayDelta, dayPct: V.deltaPct, usd: false };
    const sel = HCATS.filter(k => hSel.has(k));
    const label = sel.map(k => names[k]).join("·") + " 합계";
    if (sel.length === 1 && sel[0] === "cash") return { label, val: V.cashTotal, pnl: 0, ret: 0, day: 0, dayPct: 0, usd: false, cash: true };
    const stockCats = sel.filter(k => k !== "cash");
    const list = V.holdings.filter(h => stockCats.includes(h.cat));
    const cash = sel.includes("cash") ? V.cashTotal : 0;
    const val = list.reduce((a, h) => a + h.liveVal, 0) + cash;
    const cost = list.reduce((a, h) => a + h.cost, 0) + cash;
    const pnl = val - cost;
    const day = list.reduce((a, h) => a + h.dayChgKrw, 0);
    const out = { label, val, pnl, ret: cost > 0 ? (pnl / cost) * 100 : 0, day, dayPct: (val - day) > 0 ? (day / (val - day)) * 100 : 0, usd: false };
    if (sel.length === 1 && sel[0] === "us" && showUsd) {
      const valU = list.reduce((a, h) => a + (h.liveValUsd || 0), 0);
      const pnlU = list.reduce((a, h) => a + (h.livePnlUsd || 0), 0);
      const dayU = list.reduce((a, h) => a + (h.dayChgUsd || 0), 0);
      const costU = valU - pnlU;
      Object.assign(out, { usd: true, val: valU, pnl: pnlU, ret: costU > 0 ? (pnlU / costU) * 100 : 0, day: dayU });
    }
    return out;
  }
  function drawSummary() {
    const f = filterSummary();
    const fw = f.usd ? usd : won;
    const fs = f.usd ? sgnUsd : sgn;
    sumBox.replaceChildren(
      el("div", { class: "sum-lead" },
        el("div", { class: "sum-k" }, f.label),
        el("div", { class: "sum-tot" }, fw(f.val))
      ),
      el("div", { class: "sum-metrics" },
        el("div", { class: "sum-metric" },
          el("div", { class: "sum-mk" }, "전일대비"),
          el("div", { class: "sum-day " + dir(f.day) }, fs(f.day) + " (" + pct(f.dayPct) + ")")
        ),
        el("div", { class: "sum-metric" },
          el("div", { class: "sum-mk" }, "총손익"),
          el("div", { class: "sum-pnl " + dir(f.pnl) }, fs(f.pnl) + " (" + pct(f.ret) + ")")
        )
      )
    );
  }

  const tickerCounts = {};
  for (const h of V.holdings) tickerCounts[h.ticker] = (tickerCounts[h.ticker] || 0) + 1;

  function renderRow(h) {
    const useDollar = h.isUsd && showUsd;
    const topText = showUnitPx
      ? (useDollar ? usd(h.livePx) : won(h.livePxKrw))
      : (useDollar ? usd(h.liveValUsd) : won(h.liveVal));
    const pnlText = useDollar && h.livePnlUsd != null
      ? sgnUsd(h.livePnlUsd) + " (" + absPct(h.liveRet) + ")"
      : sgn(h.livePnl) + " (" + absPct(h.liveRet) + ")";
    const dayText = useDollar && h.dayChgUsd != null
      ? "전일 " + sgnUsd(h.dayChgUsd) + " (" + pct(h.dayChgPct) + ")"
      : "전일 " + sgn(h.dayChgKrw) + " (" + pct(h.dayChgPct) + ")";

    return el("div", { class: "hrow", onclick: () => openHoldingModal(h, D, V, live) },
      el("div", { class: "l" },
        badgeEl(h.badge),
        el("div", { class: "info" },
          el("div", { class: "nm" }, h.shortName, tickerCounts[h.ticker] > 1 ? el("span", { class: "acct-tag" }, h.acct) : null),
          el("div", { class: "qty num" }, (h.extra?.qty || 0).toLocaleString("ko-KR") + "주")
        )
      ),
      sparkSlotEl(h),
      el("div", { class: "r num" },
        el("div", { class: "v" }, topText),
        el("div", { class: "p " + dir(h.livePnl) }, pnlText),
        el("div", { class: "d " + dir(h.dayChgPct) }, dayText)
      ),
      pcCells(h)
    );
  }

  // PC 전용 표 열(모바일에서는 CSS로 숨김): 현재가·등락률·수량·평단·평가액·전일대비 손익·총손익·수익률·비중
  function pcCells(h) {
    const useDollar = h.isUsd && showUsd;
    const avgTxt = h.avgNum != null ? (useDollar ? usd(h.avgNum) : won(h.isUsd ? h.avgNum * V.fx : h.avgNum)) : (h.extra?.avg || "-");
    const cell = (k, ...kids) => el("div", { class: "pc-c pc-c-" + k }, ...kids);
    return el("div", { class: "pc-cells num" },
      cell("px", useDollar ? usd(h.livePx) : won(h.livePxKrw)),
      cell("chg", el("span", { class: dir(h.dayChgPct) }, pct(h.dayChgPct)),
        el("small", { class: dir(h.dayChgUnit) }, useDollar && h.isUsd ? sgnUsd(h.dayChgUnit) : sgn(h.isUsd ? Math.round(h.dayChgUnit * V.fx) : h.dayChgUnit))),
      cell("qty", (h.extra?.qty || 0).toLocaleString("ko-KR") + "주"),
      cell("avg", avgTxt),
      cell("val", useDollar ? usd(h.liveValUsd) : won(h.liveVal)),
      // 전일대비 손익: 모바일 행의 '전일' 금액과 같은 값·서식 (달러로 보기 시 USD)
      cell("day", el("span", { class: dir(h.dayChgPct) }, useDollar && h.dayChgUsd != null ? sgnUsd(h.dayChgUsd) : sgn(h.dayChgKrw))),
      cell("pnl", el("span", { class: dir(h.livePnl) }, useDollar && h.livePnlUsd != null ? sgnUsd(h.livePnlUsd) : sgn(h.livePnl))),
      cell("ret", el("span", { class: dir(h.liveRet) }, pct(h.liveRet))),
      cell("wt", (h.liveW ?? h.w ?? 0).toFixed(1) + "%")
    );
  }
  const pcHead = () => el("div", { class: "pc-thead" },
    el("div", { class: "pc-cells" },
        el("div", { class: "pc-c pc-c-nm" }, "종목"),
      el("div", { class: "pc-c pc-c-spark", "aria-hidden": "true" }),
    ...["현재가", "등락률", "수량", "평단", "평가액", "전일대비 손익", "총손익", "수익률", "비중"].map((t, i) =>
        el("div", { class: "pc-c pc-c-" + ["px", "chg", "qty", "avg", "val", "day", "pnl", "ret", "wt"][i] }, t))
    )
  );

  function renderCashGroup() {
    const rows = [
      { nm: "원화 현금", raw: V.cashKrw, sub: "KRW 예수금·CMA", val: won(V.cashKrw), mark: "₩", bg: "#20304f" },
      { nm: "외화 현금", sub: V.cashUsd != null ? usd(V.cashUsd) + " · 환율 " + Math.round(V.fx).toLocaleString("ko-KR") + "원" : "USD 예수금", raw: V.cashUsdKrw, val: showUsd && V.cashUsd != null ? usd(V.cashUsd) : won(V.cashUsdKrw), mark: "$", bg: "#1c3b34" },
    ];
    return el("div", { class: "hgroup cash-grp" },
      el("div", { class: "hg-head" }, el("span", { class: "hg-t" }, "현금성자산")),
      el("div", { class: "pc-thead" }, el("div", { class: "pc-cells" }, el("div", { class: "pc-c pc-c-nm" }, "항목"), el("div", { class: "pc-c pc-c-spark", "aria-hidden": "true" }), el("div", { class: "pc-c pc-c-val" }, "평가액"), el("div", { class: "pc-c pc-c-wt" }, "비중"))),
      el("div", { class: "hlist" }, rows.map(c =>
        el("div", { class: "hrow", style: "cursor:default" },
          el("div", { class: "l" },
            badgeEl({ bg: c.bg, fg: "#eff2f8", mark: c.mark, kind: "mono" }),
            el("div", { class: "info" }, el("div", { class: "nm" }, c.nm), el("div", { class: "qty num" }, c.sub))
          ),
          el("div", { class: "h-spark h-spark-empty", "aria-hidden": "true" }),
          el("div", { class: "r num" }, el("div", { class: "v" }, c.val)),
          el("div", { class: "pc-cells num" },
            el("div", { class: "pc-c pc-c-val" }, c.val),
            el("div", { class: "pc-c pc-c-wt" }, (V.total ? (c.raw / V.total) * 100 : 0).toFixed(1) + "%"))
        )
      ))
    );
  }

  function draw() {
    drawSummary();
    fpills.replaceChildren(...filters.map(([k, lb]) =>
      el("button", { class: (k === "all" ? isAllSel() : hSel.has(k)) ? "on" : "", "aria-pressed": (k === "all" ? isAllSel() : hSel.has(k)) ? "true" : "false", onclick: () => { toggleFilter(k); hFilter = isAllSel() ? "all" : [...hSel][0]; draw(); } }, lb)
    ));
    body.replaceChildren();

    const krList = V.holdings.filter(h => h.cat === "kr");
    const usList = V.holdings.filter(h => h.cat === "us");
    const etfList = V.holdings.filter(h => h.cat === "etf");

    let pxPlaced = false;
    const mkPxToggle = () => {
      pxPlaced = true;
      return el("button", { class: "px-toggle" + (showUnitPx ? " on" : ""), onclick: () => { showUnitPx = !showUnitPx; draw(); } }, el("span", { class: "ring" }), "현재가");
    };
    const mkCcyToggle = () => el("button", { class: "ccy-toggle" + (showUsd ? " on" : ""), onclick: () => { showUsd = !showUsd; draw(); } }, showUsd ? "원화로 보기" : "달러로 보기");

    if (selHas("kr") && krList.length) {
      body.append(el("div", { class: "hgroup" },
        el("div", { class: "hg-head" }, el("span", { class: "hg-t" }, "국내주식"), mkPxToggle()),
        pcHead(),
        el("div", { class: "hlist" }, krList.map(renderRow))
      ));
    }
    if (selHas("us") && usList.length) {
      body.append(el("div", { class: "hgroup" },
        el("div", { class: "hg-head" },
          el("span", { class: "hg-t" }, "해외주식"),
          el("div", { style: "display:flex;align-items:center;gap:12px" }, !pxPlaced ? mkPxToggle() : null, mkCcyToggle())
        ),
        pcHead(),
        el("div", { class: "hlist" }, usList.map(renderRow))
      ));
    }
    if (selHas("etf") && etfList.length) {
      body.append(el("div", { class: "hgroup" },
        el("div", { class: "hg-head" }, el("span", { class: "hg-t" }, "ETF"), !pxPlaced ? mkPxToggle() : null),
        pcHead(),
        el("div", { class: "hlist" }, etfList.map(renderRow))
      ));
    }
    if (selHas("cash")) body.append(renderCashGroup());
  }

  draw();
  queueMicrotask(() => { try { sparkFillAll(D, live); } catch {} });
  card.append(
    el("h2", { class: "htab-title" }, "보유종목"),
    sumBox,
    fpills,
    body
  );
  return card;
}

// ---------- 단일 페이지 세로 스크롤 렌더링 ----------
// ---------- 테마 (다크 기본 / 라이트) ----------
const THEME_KEY = "asset_app_theme";
function currentTheme() { return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark"; }
function applyTheme(t) {
  const th = t === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", th);
  document.documentElement.style.colorScheme = th;
  const m = document.querySelector('meta[name="theme-color"]');
  if (m) m.setAttribute("content", th === "light" ? "#f2f4f6" : "#000000");
  try { localStorage.setItem(THEME_KEY, th); } catch {}
  document.querySelectorAll(".theme-btn").forEach(b => setThemeBtn(b));
}
function themeIcon(light) {
  const s = sv("svg", { viewBox: "0 0 24 24", width: 16, height: 16, fill: "none", stroke: "currentColor", "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" });
  if (light) s.append(sv("path", { d: "M20.5 14.2A8.5 8.5 0 0 1 9.8 3.5a8.5 8.5 0 1 0 10.7 10.7z" })); // 라이트 상태: 달 아이콘(누르면 다크)
  else {
    s.append(sv("circle", { cx: 12, cy: 12, r: 4 }));
    for (const [x1, y1, x2, y2] of [[12, 2.2, 12, 4.6], [12, 19.4, 12, 21.8], [2.2, 12, 4.6, 12], [19.4, 12, 21.8, 12], [5.1, 5.1, 6.8, 6.8], [17.2, 17.2, 18.9, 18.9], [5.1, 18.9, 6.8, 17.2], [17.2, 6.8, 18.9, 5.1]]) s.append(sv("line", { x1, y1, x2, y2 }));
  }
  s.style.display = "block";
  return s;
}
function setThemeBtn(b) {
  const light = currentTheme() === "light";
  const label = light ? "어두운 테마로 전환" : "밝은 테마로 전환";
  b.replaceChildren(themeIcon(light));
  b.setAttribute("aria-label", label);
  b.setAttribute("title", label);
}
function themeBtnEl(extra = "") {
  const b = el("button", { class: "ib theme-btn" + extra, type: "button", onclick: () => applyTheme(currentTheme() === "light" ? "dark" : "light") });
  setThemeBtn(b);
  return b;
}

function lockIcon() {
  const s = sv("svg", { viewBox: "0 0 24 24", width: 15, height: 15, fill: "none", stroke: "currentColor", "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" });
  s.append(sv("rect", { x: 5, y: 10.5, width: 14, height: 10, rx: 2.2 }), sv("path", { d: "M8 10.5V7.5a4 4 0 0 1 8 0v3" }));
  return s;
}

function renderApp(D, live, onRefresh, onLock) {
  const V = computeView(D, live);
  return el("div", { class: "page" },
    el("div", { class: "topbar" },
      el("div", { class: "topbar-title" }, "자산현황"),
      statusPillsEl(V, live),
      el("button", { class: "ib ref-pill ref-icon" + (live.status === "loading" ? " spin" : ""), "aria-label": "새로고침", title: "새로고침", onclick: onRefresh }, el("span", { class: "ic" }, "↻")),
      themeBtnEl(),
      el("button", { class: "ib", "aria-label": "잠금", onclick: onLock }, lockIcon())
    ),
    summaryCardView(V, D),
    mixTabView(D, V, live),
    holdingsTabView(D, V, live)
  );
}

// ---------- 앱 흐름 ----------
let key = null, lastLoad = 0, currentData = null, currentLive = null;
function paintApp() {
  const locked = document.body.classList.contains("modal-open");
  const y = locked ? savedScrollY : (window.scrollY || window.pageYOffset || 0);
  $app.replaceChildren(renderApp(currentData, currentLive, refresh, lock));
  if (!locked) window.scrollTo(0, y);
  syncOpenHoldingModals();
}

async function showData(blob) {
  currentData = await decrypt(key, blob);
  currentLive = initLiveState(currentData);
  currentLive.status = "loading";
  lastLoad = Date.now();
  paintApp();

  await fetchLiveQuotes(currentData, currentLive, () => { if (currentData && currentLive) paintApp(); });
  paintApp();
}

async function refresh() {
  if (!key) return;
  try {
    if (currentData && currentLive) {
      currentLive.status = "loading";
      paintApp();
    }
    const blob = await fetchBlob();
    await showData(blob);
  } catch (e) {
    if (e && e.name === "OperationError") await lock();
    else {
      if (currentData && currentLive) {
        currentLive.status = "snapshot";
        paintApp();
      }
      toast("시세 새로고침 실패 (스냅샷 유지)");
    }
  }
}

function toast(t) {
  const n = el("div", { class: "toast" }, t);
  document.body.append(n);
  setTimeout(() => n.remove(), 2200);
}

async function lock() {
  await kvDel("key");
  key = null; currentData = null; currentLive = null;
  showLock();
}

function showLock(msg) {
  const inp = el("input", { type: "password", placeholder: "비밀번호", autocomplete: "current-password", autofocus: true, "aria-label": "비밀번호" });
  const rem = el("input", { type: "checkbox", checked: true });
  const err = el("div", { class: "err" }, msg || "");
  const btn = el("button", { class: "go", type: "submit" }, "열기");
  const form = el("form", {}, inp, el("label", {}, rem, "이 기기에서 기억"), err, btn);
  form.addEventListener("submit", async ev => {
    ev.preventDefault();
    if (!inp.value) return;
    btn.disabled = true; err.textContent = "";
    try {
      const blob = await fetchBlob();
      const k = await deriveKey(inp.value, blob);
      await decrypt(k, blob);
      key = k;
      if (rem.checked) await kvSet("key", k);
      await showData(blob);
    } catch (e) {
      err.textContent = e && e.name === "OperationError" ? "비밀번호가 맞지 않아요" : "불러오기 실패";
      btn.disabled = false; inp.select();
    }
  });
  $app.replaceChildren(el("div", { class: "lock" }, themeBtnEl(" lock-theme"), el("img", { src: "icons/icon-192.png", alt: "" }), el("h1", {}, "자산현황"), form));
}

async function boot() {
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js", { updateViaCache: "none" }).then(reg => reg.update()).catch(() => {});
  try { key = (await kvGet("key")) || null; } catch { key = null; }
  if (!key) return showLock();
  try {
    await showData(await fetchBlob());
  } catch (e) {
    if (e && e.name === "OperationError") { await kvDel("key"); key = null; showLock(); }
    else {
      $app.replaceChildren(el("div", { class: "lock" }, themeBtnEl(" lock-theme"),
        el("div", { class: "err" }, "불러오기 실패"),
        el("button", { class: "ref-pill", onclick: boot }, "다시 시도")
      ));
    }
  }
}

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && key && Date.now() - lastLoad > 60 * 1000) refresh();
});

boot();
