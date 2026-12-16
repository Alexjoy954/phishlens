# PhishLens — Phishing URL Detection & Risk Analysis Platform

PhishLens is a full-stack cybersecurity web application for passive phishing URL analysis, deterministic risk scoring, domain/TLS intelligence gathering, optional threat intelligence correlation, machine learning classification, and PDF security assessment reporting.

> **Safety First:** PhishLens **never** visits, renders, or executes content from submitted URLs. All checks rely on lexical analysis, SSRF-protected DNS/RDAP lookups, passive TLS certificate inspection, and trusted threat intelligence APIs.

---

## Features

- **Lexical URL Analysis (12+ checks):** Length, subdomain depth, raw IP hostnames, `@` symbols, Punycode/IDN homographs, URL shorteners, abuse-prone TLDs, suspicious keywords, percent-encoding, unusual characters/ports, and brand impersonation/typosquatting.
- **SSRF-Safe Domain & TLS Intelligence:** Public-IP-verified DNS (`A`/`AAAA`/`NS`/`MX`) and RDAP registration lookups (domain age, registrar, creation/expiration dates) plus passive TLS certificate metadata inspection.
- **Deterministic Risk Scoring (0–100):** Transparent indicator weights (configurable in SQLite), clear separation between heuristic suspicion and confirmed threat intelligence, and an independent **Analysis Confidence** score.
- **Optional Threat Intelligence:** VirusTotal v3, Google Safe Browsing v4, URLhaus (abuse.ch), and PhishTank — configured strictly via backend environment variables. Core analysis works without any API keys.
- **Machine Learning Module:** Domain-aware `GroupShuffleSplit` training pipeline (`ml/train.py`) supporting Logistic Regression and Random Forest with genuine evaluation metrics (Accuracy, Precision, Recall, F1, Confusion Matrix, False Positive Rate).
- **Dashboard, History & PDF Reports:** Real-time SQLite analytics, searchable/filterable scan history, CSV/JSON export, and ReportLab PDF security assessment reports.

---

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the Mermaid system diagram, [docs/API.md](docs/API.md) for REST endpoints, [docs/DATABASE_SCHEMA.md](docs/DATABASE_SCHEMA.md) for SQLite tables, and [docs/SECURITY_METHODOLOGY.md](docs/SECURITY_METHODOLOGY.md) for OWASP controls.

---

## Installation & Setup

### Prerequisites
- Python 3.11+
- Node.js 20+ and npm
- (Optional) Docker & Docker Compose

### Windows (PowerShell)

1. **Clone & configure environment:**
   ```powershell
   copy .env.example .env
   ```
2. **Backend setup:**
   ```powershell
   cd backend
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```
3. **Frontend setup (new terminal):**
   ```powershell
   cd frontend
   npm install
   npm run dev
   ```
4. Open `http://localhost:5173` in your browser.

### Kali Linux / Ubuntu / Debian

1. **Install system prerequisites (if needed):**
   ```bash
   sudo apt update && sudo apt install -y python3 python3-venv python3-pip nodejs npm
   cp .env.example .env
   ```
2. **Backend setup:**
   ```bash
   cd backend
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```
3. **Frontend setup (new terminal):**
   ```bash
   cd frontend
   npm install
   npm run dev
   ```

### Docker Compose

```bash
cp .env.example .env
docker compose up --build
```
- Frontend: `http://localhost:5173`
- Backend API: `http://localhost:8000/api/health`

---

## Optional Threat Intelligence Configuration

Edit `.env` (never commit `.env` to Git):

```env
VIRUSTOTAL_API_KEY=your_key_here
GOOGLE_SAFE_BROWSING_API_KEY=your_key_here
URLHAUS_AUTH_KEY=your_key_here
PHISHTANK_API_KEY=your_key_here
```

---

## Machine Learning Training (Optional)

Prepare a public dataset CSV with `url` and `label` (`0` = legitimate, `1` = phishing) columns (see [ml/datasets/README.md](ml/datasets/README.md)), then run from the project root:

```bash
python -m ml.train --dataset ml/datasets/your_dataset.csv
```

---

## Running Tests

From the project root (with backend `.venv` activated):

```bash
pytest tests/ -v
```

---

## Screenshots Guidance (For Portfolio)

Recommended screenshots to capture after running locally:
1. **Dashboard Overview:** Showing KPI cards, risk distribution pie chart, and indicator bar chart.
2. **URL Scanner Results:** Showing the circular risk gauge, non-clickable URL display, and indicator breakdown cards.
3. **Analytics & ML Evaluation:** Showing confusion matrix and feature importance chart.
4. **PDF Report:** First page of an exported ReportLab assessment PDF.

---

## Limitations & Troubleshooting

- **RDAP Unavailable:** Some ccTLDs or rate-limited RDAP servers may return HTTP 404/429. PhishLens lowers *Analysis Confidence* instead of adding false risk points.
- **ML Disabled Notice:** If `ml/artifacts/model.joblib` is not present, ML predictions are cleanly disabled without fabricating metrics.
- **CORS Errors:** Ensure `ALLOWED_ORIGINS` in `.env` includes your frontend origin (default `http://localhost:5173`).
