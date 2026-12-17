const $ = id => document.getElementById(id);
const C = {Low: "#10b981", Medium: "#f5b301", High: "#ef4444"};
let HIST = [], FILTER = "all";
const lvl = s => s < 35 ? "Low" : s < 65 ? "Medium" : "High";
const api = (p, o) => fetch(p, o).then(r => r.json().then(d => ({ok: r.ok, d})));
function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
function gauge(n, s) { n.style.setProperty("--p", s); n.style.setProperty("--c", C[lvl(s)]); }
function bars(node, rows, empty) {
  const max = Math.max(...rows.map(r => r[1]), 1);
  node.replaceChildren(...(rows.length ? rows.map(([k, v, label]) => {
    const row = el("div", undefined, "bar"), i = el("i"), track = el("div");
    i.style.setProperty("--w", (v / max * 100) + "%"); track.append(i);
    row.append(el("span", k.replaceAll("_", " ")), track, el("em", label ?? v)); return row;
  }) : [el("p", empty, "muted")]));
}
async function scan() {
  $("err").textContent = ""; $("go").disabled = true;
  try {
    const {ok, d} = await api("/api/scan", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({url: $("url").value})});
    if (!ok) { $("err").textContent = d.error || "Scan failed."; return; }
    show(d); refresh();
  } catch { $("err").textContent = "Could not reach the server."; }
  finally { $("go").disabled = false; }
}
function show(d) {
  $("result").hidden = false; $("result").classList.remove("fresh"); void $("result").offsetWidth; $("result").classList.add("fresh");
  $("sig").replaceChildren(...d.signals.map(x => el("div", `${x.name}: ${x.detail} (+${x.points} risk)`))); gauge($("gauge"), d.risk_score); $("score").textContent = d.risk_score;
  $("verdict").textContent = `${d.verdict}: ${d.risk_level.toLowerCase()} risk`; $("verdict").className = d.risk_level;
  $("meta").textContent = `The model gives this link a ${(d.probability * 100).toFixed(1)}% chance of being phishing. ${d.url}`;
  $("kw").replaceChildren(...(d.keywords.length ? d.keywords.map(k => el("span", k, "chip2")) : [el("span", "No suspicious keywords found", "muted")]));
  $("pdf").href = `/api/report/${d.id}`;
  $("feat").replaceChildren(...Object.entries(d.features).map(([k, v]) => { const tr = document.createElement("tr"); tr.append(el("td", k.replaceAll("_", " ")), el("td", v)); return tr; }));
  $("result").scrollIntoView({behavior: "smooth", block: "nearest"});
}
const NS = "http://www.w3.org/2000/svg";
function node(tag, attrs, text) { const n = document.createElementNS(NS, tag); for (const k in attrs) n.setAttribute(k, attrs[k]); if (text) n.textContent = text; return n; }
function trend(rows) {
  const t = $("trend"), pts = rows.slice().reverse().map(r => r.risk_score), W = 800, H = 220, L = 36, B = 24;
  const parts = [0, 50, 100].map(v => { const y = H - B - v * (H - B - 10) / 100; return [node("line", {x1: L, x2: W, y1: y, y2: y, stroke: "#1b2544"}), node("text", {x: 0, y: y + 4}, v)]; }).flat();
  if (pts.length > 1) {
    const xy = pts.map((v, i) => [L + i * (W - L) / (pts.length - 1), H - B - v * (H - B - 10) / 100]);
    const line = xy.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
    parts.push(node("path", {d: `${line} L${W} ${H - B} L${L} ${H - B} Z`, fill: "#3b82f633"}), node("path", {d: line, fill: "none", stroke: "#3b82f6", "stroke-width": 2}));
  } else parts.push(node("text", {x: W / 2 - 90, y: 100}, "Scan at least two links to see the trend"));
  t.replaceChildren(...parts);
}
function renderHist() {
  $("hist").tBodies[0].replaceChildren(...HIST.filter(r => FILTER === "all" || r.verdict === FILTER).map(r => {
    const tr = document.createElement("tr"), a = el("a", "Download", "link"), td = document.createElement("td"), u = el("td", r.url, "u");
    a.href = `/api/report/${r.id}`; u.title = r.url; td.append(a);
    tr.append(el("td", r.created_at.replace("T", " ")), u, el("td", r.verdict, r.verdict), el("td", `${r.risk_score} (${r.risk_level})`, r.risk_level), td); return tr;
  }));
}
async function refresh() {
  const [h, s, m] = await Promise.all([api("/api/history"), api("/api/stats"), api("/api/metrics")]), st = s.d;
  HIST = h.d; renderHist();
  trend(h.d);
  gauge($("gAvg"), st.avg_risk); $("avg").textContent = st.avg_risk; $("avgLvl").textContent = lvl(st.avg_risk) + " risk"; $("avgLvl").className = lvl(st.avg_risk);
  const pct = k => m.ok ? (m.d[k] * 100).toFixed(1) + "%" : "-";
  $("cards").replaceChildren(...[["Total scans", st.total], ["Phishing", st.phishing], ["Legitimate", st.legitimate], ["Accuracy", pct("accuracy")], ["ROC-AUC", pct("roc_auc")]].map(([k, v]) => { const c = el("div", undefined, "card"); c.append(el("small", k), el("b", v)); return c; }));
  const lv = ["Low", "Medium", "High"], tot = lv.reduce((a, k) => a + (st.levels[k] || 0), 0); let acc = 0;
  const seg = lv.map(k => { const a = acc, b = acc + (st.levels[k] || 0) / (tot || 1) * 100; acc = b; return `${C[k]} ${a}% ${b}%`; });
  $("donut").style.background = tot ? `conic-gradient(${seg.join(",")})` : "#1a2342"; $("dTotal").textContent = tot;
  $("legend").replaceChildren(...lv.map(k => { const li = el("li"), d = el("span", undefined, "dot"), n = el("span"); d.style.background = C[k]; n.append(d, document.createTextNode(k + " risk")); li.append(n, el("b", st.levels[k] || 0)); return li; }));
  bars($("kwBars"), st.top_keywords, "No keywords flagged yet.");
  if (m.ok) {
    bars($("featBars"), Object.entries(m.d.feature_importance).slice(0, 6).map(([k, v]) => [k, v, (v * 100).toFixed(1) + "%"]), "");
    $("metrics").replaceChildren(...["accuracy", "precision", "recall", "f1"].map(k => { const li = el("li"); li.append(el("span", k === "f1" ? "F1 score" : k[0].toUpperCase() + k.slice(1)), el("b", pct(k))); return li; }));
    const [[tn, fp], [fn, tp]] = m.d.confusion_matrix;
    $("cm").textContent = `On the test set: ${tp} phishing links caught, ${fn} missed, ${fp} false alarms, ${tn} safe links passed.`;
    $("modelChip").textContent = "Model ready"; $("modelChip").className = "chip";
  } else {
    bars($("featBars"), [], "Train the model to see feature importance.");
    $("cm").textContent = "Train the model to see performance metrics.";
    $("modelChip").textContent = "Model not trained"; $("modelChip").className = "chip warn";
  }
}
$("go").addEventListener("click", scan);
$("url").addEventListener("keydown", e => { if (e.key === "Enter") scan(); });
refresh();
const EX = ["https://github.com/python", "http://paypa1-secure-login.tk/verify/account", "http://192.168.0.1/login@bank.top"];
$("examples").replaceChildren(el("span", "Try an example:"), ...EX.map(u => { const b = el("button", u.replace(/^https?:\/\//, "").slice(0, 30)); b.addEventListener("click", () => { $("url").value = u; scan(); }); return b; }));
$("filters").addEventListener("click", e => { const b = e.target.closest("button"); if (!b) return; FILTER = b.dataset.f; [...$("filters").children].forEach(x => x.classList.toggle("on", x === b)); renderHist(); });
$("csv").addEventListener("click", () => {
  const q = v => '"' + String(v).replaceAll('"', '""') + '"';
  const rows = [["id", "time_utc", "url", "verdict", "risk_score", "risk_level"], ...HIST.map(r => [r.id, r.created_at, r.url, r.verdict, r.risk_score, r.risk_level])];
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([rows.map(r => r.map(q).join(",")).join("\n")], {type: "text/csv"}));
  a.download = "scan-history.csv"; a.click(); URL.revokeObjectURL(a.href);
});
document.addEventListener("keydown", e => { if (e.key === "/" && document.activeElement !== $("url")) { e.preventDefault(); $("url").focus(); } });
