# CyberShield AI (PhishRadar v2.0) – Threat Detection & SOC Dashboard

A full-stack, offline-capable cybersecurity threat analysis platform built with **Python (Flask)** and a dark Security Operations Center (SOC) dashboard using vanilla HTML, CSS, and JavaScript.

Designed for transparent, explainable threat detection across URLs, Bulk URL Batches, Scam/Phishing Messages, and Static Malware File Analysis — with persistent SQLite telemetry and exportable JSON/CSV/printable reports.

---

## Key Capabilities

### 1. SOC Overview & Telemetry Dashboard
- Live KPIs: Total Scans, Threats Flagged, Threat Rate %, Average Risk Score.
- SVG Verdict Distribution donut chart and Top Triggered Indicators bar chart.
- Recent scan audit table backed by SQLite.

### 2. Phishing URL Analyzer (`POST /api/predict`)
- Extracts 20+ structural, lexical, and domain features.
- Detects raw IPv4 hosts, brand/domain spoofing, punycode, URL shorteners, non-standard ports, suspicious TLDs, percent-encoding, and hostname entropy.
- Returns a 0–100 risk score, verdict, domain breakdown, and signal contribution weights.

### 3. Batch URL Scanner (`POST /api/predict-batch`)
- Scans up to 100 URLs simultaneously.
- Summarizes verdict counts and exports results to CSV.
- Includes sample URL presets.

### 4. Message & Email Scam Scanner (`POST /api/analyze-message`)
- Detects urgency, account suspension threats, OTP/PIN requests, fake KYC, and remote desktop takeover lures.
- Extracts embedded URLs and analyzes them using the phishing URL engine.

### 5. Static Malware File Analyzer (`POST /api/scan-file`)
- Non-executing, in-memory analysis (maximum 10 MB).
- Computes SHA-256, SHA-1, and MD5 hashes.
- Checks file signatures against extensions.
- Detects double extensions, high Shannon byte entropy, embedded URLs, and static script indicators.

### 6. Threat Intelligence & Audit Reporting
- Interactive scoring methodology.
- Filterable scan history.
- JSON, CSV, and printable report exports.

### 7. Real-Time Browser Extension
- Chrome / Edge Manifest V3 extension.
- Checks visited HTTP/HTTPS websites against the local Flask API.
- Displays a live risk score on the toolbar.
- Provides desktop notifications and warning banners for suspicious websites.

---

## Tech Stack

- **Backend:** Python 3.9+, Flask 3.x, tldextract, SQLite.
- **Frontend:** HTML5, CSS3, JavaScript, SVG.
- **Testing:** Python unittest and Flask test client.
- **Browser Extension:** Chrome / Edge Manifest V3.

---

## Quick Start

### 1. Activate Virtual Environment

```powershell
.venv\Scripts\activate
```

### 2. Install Dependencies

```powershell
pip install -r requirements.txt
```

### 3. Run Automated Tests

```powershell
python -m unittest discover -s tests -v
```

### 4. Start the Application

```powershell
python app.py
```

Open your browser:

`http://127.0.0.1:5000`

---

## Load the Browser Extension

1. Open `chrome://extensions` or `edge://extensions`.
2. Enable Developer Mode.
3. Click Load unpacked.
4. Select the project's `extension` folder.
5. Pin CyberShield AI to your browser toolbar.

The extension checks websites using the local API and displays warnings when suspicious activity is detected.

---

## Project Structure

```text
PhishRadar-main/
├── app.py
├── phish_features.py
├── phish_rules.py
├── message_scanner.py
├── file_scanner.py
├── history_store.py
├── requirements.txt
├── frontend/
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── extension/
├── tests/
│   ├── test_app.py
│   ├── sample_urls.json
│   └── test_api.http
└── README.md
```

---

## Presentation Notes

- Analysis is designed to run locally without external API keys.
- Use Demo Presets on the URL, Batch, Message, and Malware File tabs.
- Demonstrate the risk scoring system and explain individual detection signals.
- The project is intended for educational demonstration.

**Disclaimer:** CyberShield AI uses heuristic-based analysis. Risk scores indicate suspicious signals and do not guarantee that a website or file is safe or malicious.