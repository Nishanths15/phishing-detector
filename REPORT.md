# Project Report: AI-Based Phishing Website Detection System

## 1. Abstract
This project detects phishing URLs using a Random Forest classifier trained on lexical URL features, served through a Flask API and an interactive dark dashboard with scan history, analytics and PDF reports.

## 2. Problem statement
Phishing remains a leading cause of credential theft. Users need a fast way to assess a link before opening it, without visiting it.

## 3. Methodology
- **Data:** Kaggle phishing/legitimate URL dataset, balanced sampling, 80/20 stratified split.
- **Features (18):** URL/host length, dots, hyphens, digits, `@` symbol, IP host, HTTPS, subdomain count, path length, query parameters, suspicious keyword count, host entropy, risky TLD, shortener, `//` in path, punycode, special characters.
- **Model:** RandomForestClassifier (200 trees).
- **Risk score:** `0.7 x ML probability + 0.3 x rule-based score`; Low < 35, Medium < 65, High otherwise.

## 4. System architecture
Browser dashboard -> Flask JSON API -> feature extractor -> model -> SQLite -> PDF generator.

## 5. Results
Fill in after training on your Kaggle data (`metrics.json`, `docs/confusion_matrix.png`):

| Metric | Value |
|---|---|
| Accuracy | |
| Precision | |
| Recall | |
| F1-score | |
| ROC-AUC | |

![Confusion matrix](confusion_matrix.png)

## 6. Security considerations
Input validation, parameterised SQL, no outbound requests to scanned URLs, CSP, safe error handling, escaped PDF content.

## 7. Limitations and future work
URL-only features miss page-content signals. Future work: WHOIS/domain age, HTML analysis, browser extension, user accounts and rate limiting.

## 8. Conclusion
The system gives an explainable, fast first-line assessment of suspicious URLs.
