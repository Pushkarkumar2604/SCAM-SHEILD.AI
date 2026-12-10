# CyberShield AI (PhishRadar v2.0) – Threat Detection & SOC Dashboard

A full-stack, offline-capable cybersecurity threat analysis platform built with **Python (Flask)** and a **dark Security Operations Center (SOC) dashboard** in vanilla HTML/CSS/JavaScript.

Designed for transparent, explainable threat detection across **URLs**, **Bulk URL Batches**, **Scam/Phishing Messages**, and **Static Malware File Analysis** — with persistent SQLite telemetry and exportable JSON/CSV/printable reports.

---

## Key Capabilities

1. **SOC Overview & Telemetry Dashboard**
   - Live KPIs (Total Scans, Threats Flagged, Threat Rate %, Average Risk Score)
   - SVG Verdict Distribution donut chart & Top Triggered Indicators bar chart
   - Recent scan audit table backed by SQLite (`data/scan_history.db`)

2. **Phishing URL Analyzer (`POST /api/predict`)**
   - Extracts 20+ structural, lexical, and domain features (`phish_features.py`)
   - Detects raw IPv4 hosts, brand/domain spoofing inside subdomains, punycode (`xn--`), URL shorteners, non-standard ports, suspicious TLDs, percent-encoding, and Shannon hostname entropy
   - Returns calibrated `0–100` risk score, verdict (`Legitimate`, `Suspicious`, `Phishing`), domain anatomy breakdown, and per-signal contribution weights (`phish_rules.py`)

3. **Batch URL Scanner (`POST /api/predict-batch`)**
   - Scans up to 100 URLs simultaneously, summarizes verdict counts, and exports results to CSV
   - Includes 1-click loading of `tests/sample_urls.json`

4. **Message & Email Scam Scanner (`POST /api/analyze-message`)**
   - Detects social-engineering lures (urgency, account suspension threats, OTP/PIN requests, fake KYC, remote desktop takeover tools)
   - Automatically extracts embedded URLs and runs them through the Phishing URL Engine

5. **Static Malware File Analyzer (`POST /api/scan-file`)**
   - **Non-executing, in-memory only** analysis (max 10 MB)
   - Computes `SHA-256`, `SHA-1`, and `MD5` cryptographic hashes
   - Inspects leading **magic bytes** vs. file extension to detect masquerading (e.g., an `MZ` executable renamed to `.pdf`)
   - Flags double extensions (e.g., `invoice.pdf.exe`), high **Shannon byte entropy** (packed/obfuscated payloads), embedded URLs, and static script/LOLBin IOCs

6. **Threat Intel & Audit Reporting (`/api/stats`, `/api/history`, `/api/samples`)**
   - Interactive scoring methodology table for presentation Q&A
   - Filterable scan history with JSON, CSV, and printable report exports

7. **Real-Time Browser Extension (`extension/` — Chrome / Edge MV3)**
   - Runs in the background (`background.js`) and automatically checks every visited `http://` / `https://` website against `POST http://127.0.0.1:5000/api/predict` (with a built-in client-side fallback if the local server is stopped).
   - Updates the toolbar badge with the live `0–100` risk score, fires desktop notifications, and injects a Shadow DOM warning banner (`content.js`) on `Suspicious` or `Phishing` sites.

---

## Tech Stack
- **Backend:** Python 3.9+, Flask 3.x, `tldextract`, `sqlite3` (stdlib)
- **Frontend:** Vanilla HTML5, CSS3, ES6+ JavaScript, inline SVG visualizations (zero external CDN dependencies)
- **Testing:** Python `unittest` + Flask `test_client`

---

## Quick Start

```powershell
# 1) Activate virtual environment
.venv\Scripts\activate

# 2) Install dependencies (if not already installed)
pip install -r requirements.txt

# 3) Run automated test suite
python -m unittest discover -s tests -v

# 4) Start the SOC server
python app.py
```

Open in your browser: `http://127.0.0.1:5000`

### Load the Browser Extension (Chrome / Edge)
1. Open `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select `D:\PhishRadar-main\extension`.
4. Pin **CyberShield AI** to your toolbar. Every site you visit is now scanned in the background, and risky sites trigger both a browser notification and an on-page warning banner.

---

## Project Structure

```text
PhishRadar-main/
├─ app.py               # Flask REST API & static SOC frontend host
├─ phish_features.py    # URL normalization & 20+ lexical/domain/entropy features
├─ phish_rules.py       # Weighted risk scoring & human-readable explanations
├─ message_scanner.py   # Scam/social-engineering detector + URL chaining
├─ file_scanner.py      # Non-executing static file, magic-byte, hash & entropy analyzer
├─ history_store.py     # SQLite telemetry & audit history persistence
├─ requirements.txt
├─ frontend/
│  ├─ index.html        # Multi-view SOC dashboard UI
│  ├─ styles.css        # Dark SOC theme & print styles
│  └─ app.js            # Interactive charts, presets, exports & API client
└─ tests/
   ├─ test_app.py       # Unit & Flask API integration tests
   ├─ sample_urls.json  # Sample phishing & benign URL dataset
   └─ test_api.http     # REST client test requests
```

---

## Presentation Notes
- All analysis runs **100% locally and offline** — safe for live classroom/auditorium demos without relying on internet access or external API keys.
- Use the built-in **Demo Presets** on the URL, Batch, Message, and Malware File tabs (including safe synthetic file simulations) to demonstrate detections smoothly during your presentation.
- Educational demonstration project; heuristic scores indicate risk signals rather than absolute safety guarantees.
