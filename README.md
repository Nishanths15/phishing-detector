# PhishGuard - AI-Based Phishing Website Detection System

A machine-learning web app that analyses a URL and tells you how likely it is to be phishing. Built with Python, scikit-learn, Flask, SQLite and a dark HTML/CSS/JavaScript dashboard. URLs are analysed lexically and **never visited**.

![Dashboard](screenshots/dashboard.png)

## Screenshots
| Scan result | History and analytics | Mobile |
|---|---|---|
| ![Scan result](screenshots/scan-result.png) | ![History](screenshots/history.png) | ![Mobile](screenshots/mobile.png) |

![Confusion matrix](docs/confusion_matrix.png)

## Features
1. URL phishing detection
2. Machine learning prediction (Random Forest)
3. URL feature extraction (18 lexical features)
4. Suspicious keyword analysis, brand-impersonation and look-alike domain signals, optional domain-age lookup
5. Risk score (70% ML probability + 30% rule-based signals)
6. Scan history
7. SQLite database (parameterised queries)
8. Security analytics dashboard
9. PDF security reports (ReportLab)
10. Model performance evaluation (accuracy, precision, recall, F1, ROC-AUC, confusion matrix)
11. Input validation and secure error handling
12. Responsive dark-themed interface

## Quick start
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
# Optional: download a Kaggle dataset into data/ (see below)
python train_model.py
python app.py            # open http://127.0.0.1:5000
```

## Docker
```bash
docker build -t phishguard . && docker run -p 5000:5000 phishguard
```
See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for volumes, environment variables and hosting.

## Dataset (Kaggle)
Download e.g. **"Phishing Site URLs"** from Kaggle and place the CSV in `data/`. The trainer detects the URL and label columns (`bad/good`, `phishing/legitimate` or `1/0`) and uses a balanced sample of up to 60,000 rows. With no CSV it trains on a small synthetic set so you can try the app immediately (its metrics will be unrealistically high; use real data for your report).

## API
| Method | Route | Purpose |
|---|---|---|
| POST | `/api/scan` | Scan `{"url": "..."}` |
| GET | `/api/history` | Last 50 scans |
| GET | `/api/stats` | Dashboard analytics |
| GET | `/api/metrics` | Model evaluation |
| GET | `/api/report/<id>` | PDF report |

## Security notes
Length/character/scheme/host validation, parameterised SQL, generic error messages with server-side logging, CSP and security headers, `textContent` rendering to prevent XSS, debug mode off.

## Limitations
URL-only features cannot see page content, so new or well-disguised phishing sites can be missed and legitimate sites can be flagged. Treat results as one signal.

## Project structure
`app.py` Flask API - `features.py` feature extraction - `train_model.py` training/evaluation - `templates/`, `static/` dashboard - `docs/REPORT.md` project report - `screenshots/` images
