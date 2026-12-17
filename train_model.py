"""Train and evaluate the phishing URL classifier.
Usage: python train_model.py   (uses the first CSV in data/, else a synthetic demo set)"""
import json
import random
import string
from pathlib import Path

import joblib
import matplotlib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import train_test_split

from features import FEATURE_NAMES, extract

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

BAD = {"bad", "phishing", "malicious", "1", "yes"}


def load_kaggle(path):
    df = pd.read_csv(path)
    cols = {c.lower(): c for c in df.columns}
    ucol = cols.get("url") or cols.get("urls")
    lcol = cols.get("label") or cols.get("status") or cols.get("result") or cols.get("class")
    if not ucol or not lcol:
        raise SystemExit(f"CSV needs URL and label columns, found: {list(df.columns)}")
    y = df[lcol].astype(str).str.lower().str.strip().isin(BAD).astype(int)
    out = pd.DataFrame({"url": df[ucol].astype(str), "label": y})
    n = min(30000, out.label.value_counts().min())  # balanced sample keeps training fast
    return out.groupby("label").sample(n, random_state=42)


def synthetic(n=3000):
    rnd = random.Random(42)
    good = ["google.com", "github.com", "wikipedia.org", "python.org", "stackoverflow.com",
            "amazon.com", "microsoft.com", "bbc.co.uk", "nytimes.com", "kaggle.com"]
    kws = ["login", "verify", "secure", "account", "update", "paypal", "confirm", "banking"]
    tlds = ["tk", "xyz", "top", "ml", "click", "icu"]
    rows = []
    for _ in range(n):
        slug = "".join(rnd.choices(string.ascii_lowercase, k=rnd.randint(3, 9)))
        rows.append((f"https://{rnd.choice(['www.', ''])}{rnd.choice(good)}/{slug}", 0))
        if rnd.random() < .3:
            host = ".".join(str(rnd.randint(1, 255)) for _ in range(4))
        else:
            host = f"{rnd.choice(kws)}-{rnd.choice(kws)}.{slug}.{rnd.choice(tlds)}"
        scheme = rnd.choice(["http", "https"])
        rows.append((f"{scheme}://{host}/{rnd.choice(kws)}/{slug}?id={rnd.randint(1, 9999)}", 1))
    return pd.DataFrame(rows, columns=["url", "label"])


def main():
    csvs = sorted(Path("data").glob("*.csv"))
    df = load_kaggle(csvs[0]) if csvs else synthetic()
    source = csvs[0].name if csvs else "synthetic demo data"
    print(f"Dataset: {source} ({len(df)} rows)")
    X = pd.DataFrame([extract(u)[0] for u in df.url])[FEATURE_NAMES]
    X_tr, X_te, y_tr, y_te = train_test_split(X, df.label, test_size=.2, stratify=df.label,
                                              random_state=42)
    model = RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=42).fit(X_tr, y_tr)
    pred, prob = model.predict(X_te), model.predict_proba(X_te)[:, 1]
    cm = confusion_matrix(y_te, pred)
    metrics = {
        "dataset": source, "samples": int(len(df)),
        "accuracy": round(accuracy_score(y_te, pred), 4),
        "precision": round(precision_score(y_te, pred), 4),
        "recall": round(recall_score(y_te, pred), 4),
        "f1": round(f1_score(y_te, pred), 4), "roc_auc": round(roc_auc_score(y_te, prob), 4),
        "confusion_matrix": cm.tolist(),
        "feature_importance": dict(sorted(zip(FEATURE_NAMES, map(lambda v: round(float(v), 4),
                                   model.feature_importances_)), key=lambda kv: -kv[1])),
    }
    joblib.dump(model, "model.joblib")
    Path("metrics.json").write_text(json.dumps(metrics, indent=2))
    fig, ax = plt.subplots(figsize=(4, 3.4))
    ax.imshow(cm, cmap="Blues")
    for (i, j), v in zip([(i, j) for i in range(2) for j in range(2)], cm.ravel()):
        ax.text(j, i, v, ha="center", va="center")
    ax.set_xticks([0, 1], ["Legit", "Phish"])
    ax.set_yticks([0, 1], ["Legit", "Phish"])
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    fig.tight_layout()
    fig.savefig("docs/confusion_matrix.png", dpi=150)
    print(json.dumps({k: v for k, v in metrics.items() if k != "feature_importance"}, indent=2))


if __name__ == "__main__":
    main()
