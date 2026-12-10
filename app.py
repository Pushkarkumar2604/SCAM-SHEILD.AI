from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from flask import Flask, jsonify, request

from file_scanner import MAX_FILE_BYTES, analyze_file_bytes
from history_store import HistoryStore
from message_scanner import analyze_message
from phish_features import extract_features, normalize_url, url_from_request
from phish_rules import EXPLANATIONS, WEIGHTS, label_from_score, score_from_features

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__, static_folder="frontend", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_BYTES + 1024 * 64  # small multipart overhead allowance

history_store = HistoryStore()


@app.after_request
def add_cors_headers(response: Any):
    origin = request.headers.get("Origin", "")
    if origin.startswith(("chrome-extension://", "edge-extension://", "moz-extension://", "http://127.0.0.1", "http://localhost")):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    return response


@app.errorhandler(413)
def handle_payload_too_large(_err: Any):
    return jsonify({"ok": False, "error": "File exceeds maximum allowed size of 10 MB."}), 413


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.get("/api/health")
def health():
    stats = history_store.get_stats()
    return jsonify({
        "ok": True,
        "service": "CyberShield AI (PhishRadar Engine)",
        "version": "2.0.0",
        "engines": {
            "url_phishing": "active",
            "batch_url": "active",
            "message_scam": "active",
            "static_malware": "active",
        },
        "total_scans_logged": stats["total_scans"],
    })


@app.get("/api/samples")
def samples():
    sample_file = os.path.join(BASE_DIR, "tests", "sample_urls.json")
    batch_urls: List[str] = []
    if os.path.exists(sample_file):
        with open(sample_file, "r", encoding="utf-8") as fh:
            batch_urls = json.load(fh).get("urls", [])

    return jsonify({
        "ok": True,
        "urls": [
            {"name": "Legitimate (Microsoft)", "url": "https://www.microsoft.com/en-us/"},
            {"name": "Brand Spoofing Subdomain", "url": "http://paypal.com.login.verify-security-alert.example.com/"},
            {"name": "Raw IP Credential Lure", "url": "http://192.168.0.5/secure-login?user=admin"},
            {"name": "Punycode Homograph", "url": "https://xn--pple-43d.com/account/login"},
            {"name": "Suspicious TLD + Params", "url": "https://example-bank-security-alert.xyz/login/verify?acc=123456"},
            {"name": "URL Shortener", "url": "https://bit.ly/49Rkabc"},
        ],
        "messages": [
            {
                "name": "Bank KYC Phishing SMS",
                "message": "URGENT: Your bank account suspended due to KYC expired. Verify your account immediately or share OTP at http://sbi-kyc-update.xyz/login?id=9921",
            },
            {
                "name": "Remote Support Scam",
                "message": "Customer care alert: unauthorized login detected. Install AnyDesk immediately and call our tech support officer to claim refund of $450.",
            },
            {
                "name": "Legitimate Meeting Reminder",
                "message": "Hi team, reminder that our cybersecurity project presentation rehearsal starts at 3:30 PM in Lab 4. Please bring your slides.",
            },
        ],
        "batch_urls": batch_urls,
        "scoring_model": {
            "weights": WEIGHTS,
            "explanations": EXPLANATIONS,
        },
    })


@app.get("/api/stats")
def stats():
    return jsonify({
        "ok": True,
        "stats": history_store.get_stats(),
        "recent": history_store.get_history(limit=12),
    })


@app.route("/api/history", methods=["GET", "DELETE"])
def history():
    if request.method == "DELETE":
        history_store.clear()
        return jsonify({"ok": True, "message": "Scan history cleared."})

    limit = request.args.get("limit", default=50, type=int)
    return jsonify({
        "ok": True,
        "history": history_store.get_history(limit=limit),
    })


# URL DETECTOR
@app.post("/api/predict")
def predict():
    try:
        data = request.get_json(silent=True) or {}
        url = url_from_request(data).strip()

        if not url:
            return jsonify({"ok": False, "error": "Enter a URL"}), 400

        norm = normalize_url(url)
        features = extract_features(norm)
        score, signals = score_from_features(features)
        label = label_from_score(score)

        history_store.record_scan(
            scan_type="url",
            target=norm,
            score=score,
            label=label,
            signals=[s["feature"] for s in signals],
        )

        return jsonify({
            "ok": True,
            "url": norm,
            "label": label,
            "score": score,
            "features": features,
            "signals": signals,
        })

    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


# BATCH URL DETECTOR
@app.post("/api/predict-batch")
def predict_batch():
    try:
        data = request.get_json(silent=True) or {}
        urls = data.get("urls", [])

        if not isinstance(urls, list) or not urls:
            return jsonify({"ok": False, "error": "Enter URLs"}), 400

        cleaned = [str(u).strip() for u in urls if isinstance(u, str) and u.strip()]
        if not cleaned:
            return jsonify({"ok": False, "error": "Enter at least one valid URL"}), 400
        if len(cleaned) > 100:
            return jsonify({"ok": False, "error": "Maximum 100 URLs per batch scan"}), 400

        results: List[Dict[str, Any]] = []
        counts = {"Phishing": 0, "Suspicious": 0, "Legitimate": 0}
        total_score = 0

        for raw_url in cleaned:
            norm = normalize_url(raw_url)
            features = extract_features(norm)
            score, signals = score_from_features(features)
            label = label_from_score(score)
            counts[label] += 1
            total_score += score

            results.append({
                "url": norm,
                "label": label,
                "score": score,
                "features": features,
                "signals": signals,
            })

        avg_score = round(total_score / len(results), 1)
        max_item = max(results, key=lambda r: r["score"])
        history_store.record_scan(
            scan_type="batch",
            target=f"Batch ({len(results)} URLs) — top: {max_item['url']}",
            score=int(round(avg_score)),
            label=max_item["label"],
            signals=[s["feature"] for s in max_item["signals"][:4]],
        )

        return jsonify({
            "ok": True,
            "summary": {
                "total": len(results),
                "average_score": avg_score,
                "counts": counts,
                "highest_risk_url": max_item["url"],
                "highest_risk_score": max_item["score"],
            },
            "results": results,
        })

    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


# FAKE MESSAGE / SCAM DETECTOR
@app.post("/api/analyze-message")
def message_detector():
    try:
        data = request.get_json(silent=True) or {}
        message = data.get("message", "")

        if not isinstance(message, str) or not message.strip():
            return jsonify({"ok": False, "error": "Enter a message"}), 400

        if len(message) > 10000:
            return jsonify({"ok": False, "error": "Message is too long"}), 400

        analysis = analyze_message(message)
        history_store.record_scan(
            scan_type="message",
            target=message.strip().replace("\n", " ")[:120],
            score=analysis["score"],
            label=analysis["label"],
            signals=[s["feature"] for s in analysis["signals"]],
        )

        return jsonify({
            "ok": True,
            **analysis,
        })

    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


# STATIC MALWARE FILE SCANNER
@app.post("/api/scan-file")
def scan_file():
    try:
        if "file" not in request.files:
            return jsonify({"ok": False, "error": "No file uploaded"}), 400

        uploaded = request.files["file"]
        if not uploaded or not uploaded.filename:
            return jsonify({"ok": False, "error": "Select a valid file"}), 400

        data = uploaded.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            return jsonify({"ok": False, "error": "File size must be 10 MB or less."}), 413

        analysis = analyze_file_bytes(uploaded.filename, data)
        history_store.record_scan(
            scan_type="file",
            target=f"{analysis['filename']} ({analysis['detected_type']})",
            score=analysis["score"],
            label=analysis["label"],
            signals=analysis["signals"],
        )

        return jsonify({
            "ok": True,
            **analysis,
        })

    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
