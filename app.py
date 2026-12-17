"""Flask backend: validation, ML prediction, risk scoring, SQLite history, PDF reports."""
import io
import json
import logging
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import joblib
import pandas as pd
from flask import Flask, g, jsonify, render_template, request, send_file
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from features import FEATURE_NAMES, extract, normalize
from signals import analyze

BASE = Path(__file__).parent
DB = Path(os.getenv("DB_PATH", BASE / "scans.db"))
MAX_LEN = 2048
app = Flask(__name__)
logging.basicConfig(level=logging.INFO)
model = joblib.load(BASE / "model.joblib") if (BASE / "model.joblib").exists() else None


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


with sqlite3.connect(DB) as c:
    c.execute("""CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT,
        verdict TEXT, probability REAL, risk_score INTEGER, risk_level TEXT, keywords TEXT,
        features TEXT, created_at TEXT, signals TEXT)""")
    try:
        c.execute("ALTER TABLE scans ADD COLUMN signals TEXT")
    except sqlite3.OperationalError:
        pass  # column already exists


@app.after_request
def headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'; script-src 'self'"
    return r


def validate(raw):
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Enter a URL to scan.")
    raw = raw.strip()
    if len(raw) > MAX_LEN or re.search(r"[\s\x00-\x1f]", raw):
        raise ValueError("URL is too long or contains spaces or control characters.")
    try:
        p = urlparse(normalize(raw))
        host = p.hostname or ""
    except ValueError:
        raise ValueError("That URL is malformed.")
    if p.scheme not in ("http", "https") or not re.fullmatch(r"[a-z0-9.\-]{1,253}", host.lower()):
        raise ValueError("Only http/https URLs with a valid host name can be scanned.")
    return normalize(raw)


def heuristic(f):
    s = (15 * f["keyword_count"] + 25 * f["has_ip"] + 20 * f["at_symbol"] + 15 * f["risky_tld"]
         + 10 * (1 - f["https"]) + 10 * f["shortener"] + 8 * min(f["subdomains"], 3)
         + 10 * f["punycode"] + 5 * min(f["hyphens"], 3))
    return min(100, s)


def level(score):
    return "Low" if score < 35 else "Medium" if score < 65 else "High"


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/scan")
def scan():
    if model is None:
        return jsonify(error="Model not trained yet. Run: python train_model.py"), 503
    try:
        url = validate((request.get_json(silent=True) or {}).get("url"))
    except ValueError as e:
        return jsonify(error=str(e)), 400
    f, kws = extract(url)
    sig = analyze(urlparse(url).hostname or "")
    prob = float(model.predict_proba(pd.DataFrame([f])[FEATURE_NAMES])[0][1])
    score = round(0.7 * prob * 100 + 0.3 * min(100, heuristic(f) + sig["points"]))
    verdict = "Phishing" if prob >= 0.5 or score >= 60 else "Legitimate"
    cur = db().execute("INSERT INTO scans(url,verdict,probability,risk_score,risk_level,keywords,"
                       "features,created_at,signals) VALUES(?,?,?,?,?,?,?,?,?)",
                       (url, verdict, round(prob, 4), score, level(score), json.dumps(kws),
                        json.dumps(f), datetime.now(timezone.utc).isoformat(timespec="seconds"), json.dumps(sig["signals"])))
    db().commit()
    return jsonify(id=cur.lastrowid, url=url, verdict=verdict, probability=round(prob, 4),
                   risk_score=score, risk_level=level(score), keywords=kws, features=f, signals=sig["signals"])


@app.get("/api/history")
def history():
    rows = db().execute("SELECT id,url,verdict,risk_score,risk_level,created_at FROM scans "
                        "ORDER BY id DESC LIMIT 50").fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/api/stats")
def stats():
    d = db()
    total = d.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    ph = d.execute("SELECT COUNT(*) FROM scans WHERE verdict='Phishing'").fetchone()[0]
    avg = d.execute("SELECT COALESCE(AVG(risk_score),0) FROM scans").fetchone()[0]
    lv = {r[0]: r[1] for r in d.execute("SELECT risk_level, COUNT(*) FROM scans GROUP BY risk_level")}
    kw = {}
    for (k,) in d.execute("SELECT keywords FROM scans"):
        for w in json.loads(k):
            kw[w] = kw.get(w, 0) + 1
    top = sorted(kw.items(), key=lambda x: -x[1])[:6]
    return jsonify(total=total, phishing=ph, legitimate=total - ph, avg_risk=round(avg),
                   levels=lv, top_keywords=top)


@app.get("/api/metrics")
def metrics():
    p = BASE / "metrics.json"
    return jsonify(json.loads(p.read_text())) if p.exists() else (jsonify(error="No metrics yet."), 404)


@app.get("/api/report/<int:scan_id>")
def report(scan_id):
    r = db().execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not r:
        return jsonify(error="Scan not found."), 404
    st = getSampleStyleSheet()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title=f"Scan report #{scan_id}")

    def table(rows):
        t = Table(rows, colWidths=[140, 330])
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), .4, colors.grey),
                               ("BACKGROUND", (0, 0), (0, -1), colors.whitesmoke),
                               ("FONTSIZE", (0, 0), (-1, -1), 9), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    safe_url = r["url"].replace("&", "&amp;").replace("<", "&lt;")
    feats = json.loads(r["features"])
    sigs = json.loads(r["signals"] or "[]")
    story = [Paragraph("Phishing URL Security Report", st["Title"]),
             Paragraph(f"Scan #{scan_id} - {r['created_at']} UTC", st["Normal"]), Spacer(1, 12),
             table([["URL", Paragraph(safe_url, st["Normal"])], ["Verdict", r["verdict"]],
                    ["ML phishing probability", f"{r['probability'] * 100:.1f}%"],
                    ["Risk score", f"{r['risk_score']}/100 ({r['risk_level']})"],
                    ["Suspicious keywords", ", ".join(json.loads(r["keywords"])) or "None"]]),
             Spacer(1, 14), Paragraph("Detection signals", st["Heading2"]),
             table([[s["name"], f'{s["detail"]} (+{s["points"]})'] for s in sigs] or [["None", "No extra signals triggered"]]),
             Spacer(1, 14), Paragraph("Extracted features", st["Heading2"]),
             table([[k, str(v)] for k, v in feats.items()]), Spacer(1, 14),
             Paragraph("This is an automated, URL-only assessment and may produce false results. "
                       "Treat it as one signal, not a guarantee of safety.", st["Italic"])]
    doc.build(story)
    buf.seek(0)
    return send_file(buf, mimetype="application/pdf", download_name=f"scan-report-{scan_id}.pdf")


@app.errorhandler(404)
def nf(_):
    return jsonify(error="Not found."), 404


@app.errorhandler(Exception)
def fail(e):
    app.logger.exception("Unhandled error: %s", e)
    return jsonify(error="Something went wrong. Please try again."), 500


if __name__ == "__main__":
    app.run(debug=False)
