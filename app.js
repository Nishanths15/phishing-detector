const $ = id => document.getElementById(id);
const COLORS = {Low: "var(--green)", Medium: "var(--amber)", High: "var(--red)"};
const api = (path, opt) => fetch(path, opt).then(r => r.json().then(d => ({ok: r.ok, d})));
function el(tag, text, cls) { const e = document.createElement(tag); e.textContent = text; if (cls) e.className = cls; return e; }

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
  $("result").hidden = false;
  $("gauge").style.setProperty("--p", d.risk_score); $("gauge").style.setProperty("--c", COLORS[d.risk_level]);
  $("score").textContent = d.risk_score;
  $("verdict").textContent = `${d.verdict} - ${d.risk_level} risk`; $("verdict").className = d.risk_level;
  $("meta").textContent = `ML phishing probability ${(d.probability * 100).toFixed(1)}% - ${d.url}`;
  $("kw").replaceChildren(...(d.keywords.length ? d.keywords.map(k => el("span", k, "chip")) : [el("span", "No suspicious keywords found", "muted")]));
  $("pdf").href = `/api/report/${d.id}`;
  $("feat").replaceChildren(...Object.entries(d.features).map(([k, v]) => { const tr = document.createElement("tr"); tr.append(el("td", k.replaceAll("_", " ")), el("td", v)); return tr; }));
}
async function refresh() {
  const [h, s, m] = await Promise.all([api("/api/history"), api("/api/stats"), api("/api/metrics")]);
  $("hist").tBodies[0].replaceChildren(...h.d.map(r => {
    const tr = document.createElement("tr"), a = el("a", "PDF", "link"); a.href = `/api/report/${r.id}`;
    const u = el("td", r.url, "u"); u.title = r.url; const td = document.createElement("td"); td.append(a);
    tr.append(el("td", r.created_at.replace("T", " ")), u, el("td", r.verdict, r.verdict), el("td", `${r.risk_score} (${r.risk_level})`, r.risk_level), td); return tr;
  }));
  const st = s.d; $("donut").style.setProperty("--p", st.total ? st.phishing / st.total * 100 : 0);
  $("kpis").replaceChildren(...[["Total scans", st.total], ["Phishing", st.phishing], ["Legitimate", st.legitimate], ["Average risk", st.avg_risk]].map(([k, v]) => { const li = document.createElement("li"); li.append(el("span", k), el("b", v)); return li; }));
  $("topkw").replaceChildren(...(st.top_keywords.length ? st.top_keywords.map(([k, n]) => el("span", `${k} (${n})`, "chip")) : [el("span", "No data yet", "muted")]));
  if (m.ok) {
    $("metrics").replaceChildren(...["accuracy", "precision", "recall", "f1", "roc_auc"].map(k => { const li = document.createElement("li"); li.append(el("span", k.replace("_", " ")), el("b", (m.d[k] * 100).toFixed(1) + "%")); return li; }));
    const [[tn, fp], [fn, tp]] = m.d.confusion_matrix;
    $("cm").textContent = `Test set: ${tp} caught, ${fn} missed, ${fp} false alarms, ${tn} correct passes.`;
  } else $("cm").textContent = "Train the model to see performance metrics.";
}
$("go").addEventListener("click", scan);
$("url").addEventListener("keydown", e => { if (e.key === "Enter") scan(); });
refresh();
