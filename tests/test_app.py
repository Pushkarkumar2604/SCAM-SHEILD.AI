from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import app as app_module
from file_scanner import analyze_file_bytes, calculate_shannon_entropy
from history_store import HistoryStore
from message_scanner import analyze_message
from phish_features import extract_features, normalize_url
from phish_rules import label_from_score, score_from_features


class PhishEngineTests(unittest.TestCase):
    def test_legitimate_url_scores_low(self):
        norm = normalize_url("https://www.microsoft.com/en-us/")
        feats = extract_features(norm)
        score, _ = score_from_features(feats)
        self.assertEqual(label_from_score(score), "Legitimate")
        self.assertLess(score, 40)

    def test_brand_spoofing_subdomain_flagged(self):
        norm = normalize_url("http://paypal.com.login.verify-security-alert.example.com/")
        feats = extract_features(norm)
        self.assertEqual(feats["brand_impersonation"], 1)
        self.assertEqual(feats["domain_like_in_subdomain"], 1)
        score, signals = score_from_features(feats)
        self.assertGreaterEqual(score, 60)
        self.assertEqual(label_from_score(score), "Phishing")
        self.assertTrue(any(s["feature"] == "brand_impersonation" for s in signals))

    def test_ip_host_flagged_high(self):
        norm = normalize_url("http://192.168.0.5/secure-login?user=admin")
        feats = extract_features(norm)
        self.assertEqual(feats["has_ip_in_host"], 1)
        score, _ = score_from_features(feats)
        self.assertGreaterEqual(score, 40)

    def test_domain_like_in_path_fixed_regex(self):
        norm = normalize_url("https://example.org/redirect/paypal.com/login")
        feats = extract_features(norm)
        self.assertEqual(feats["domain_like_in_path"], 1)


class FileAndMessageScannerTests(unittest.TestCase):
    def test_clean_text_file(self):
        result = analyze_file_bytes("notes.txt", b"Hello college presentation team!\n")
        self.assertEqual(result["label"], "Low Risk")
        self.assertFalse(result["extension_mismatch"])
        self.assertEqual(len(result["sha256"]), 64)

    def test_spoofed_pdf_with_mz_and_powershell_ioc(self):
        payload = b"MZ\x90\x00powershell.exe -EncodedCommand ZWNobyB0ZXN0 http://evil-c2.xyz/bin"
        result = analyze_file_bytes("invoice.pdf", payload)
        self.assertTrue(result["extension_mismatch"])
        self.assertEqual(result["label"], "High Risk")
        self.assertGreaterEqual(result["score"], 60)
        self.assertIn("http://evil-c2.xyz/bin", result["embedded_urls"])

    def test_double_extension_detected(self):
        result = analyze_file_bytes("report.pdf.exe", b"plain bytes")
        self.assertGreaterEqual(result["score"], 60)
        self.assertTrue(any("Double extension" in s for s in result["signals"]))

    def test_shannon_entropy_bounds(self):
        self.assertEqual(calculate_shannon_entropy(b"AAAAAA"), 0.0)
        self.assertGreater(calculate_shannon_entropy(bytes(range(256))), 7.9)

    def test_message_scanner_chains_url_analysis(self):
        msg = "URGENT: Your account suspended! Verify KYC with OTP at http://192.168.0.5/secure-login"
        res = analyze_message(msg)
        self.assertEqual(res["label"], "High Risk")
        self.assertGreaterEqual(res["score"], 50)
        self.assertEqual(len(res["url_analyses"]), 1)
        self.assertGreaterEqual(res["url_analyses"][0]["score"], 40)


class FlaskApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.test_db = os.path.join(self.tmp_dir.name, "test_history.db")
        self.orig_store = app_module.history_store
        app_module.history_store = HistoryStore(self.test_db)
        app_module.app.config["TESTING"] = True
        self.client = app_module.app.test_client()

    def tearDown(self):
        app_module.history_store = self.orig_store
        self.tmp_dir.cleanup()

    def test_health_and_samples(self):
        r1 = self.client.get("/api/health")
        self.assertEqual(r1.status_code, 200)
        self.assertTrue(r1.get_json()["ok"])

        r2 = self.client.get("/api/samples")
        self.assertEqual(r2.status_code, 200)
        self.assertGreater(len(r2.get_json()["urls"]), 0)

    def test_predict_and_history_logging(self):
        resp = self.client.post("/api/predict", json={"url": "https://www.microsoft.com/en-us/"})
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["label"], "Legitimate")

        stats = self.client.get("/api/stats").get_json()
        self.assertEqual(stats["stats"]["total_scans"], 1)

    def test_predict_batch_sample_urls(self):
        with open(os.path.join(PROJECT_ROOT, "tests", "sample_urls.json"), "r", encoding="utf-8") as fh:
            payload = json.load(fh)
        resp = self.client.post("/api/predict-batch", json=payload)
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["summary"]["total"], len(payload["urls"]))

    def test_analyze_message_endpoint(self):
        resp = self.client.post("/api/analyze-message", json={
            "message": "Your account blocked! Click here to verify your account and enter OTP."
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["label"], "High Risk")

    def test_scan_file_endpoint(self):
        resp = self.client.post(
            "/api/scan-file",
            data={"file": (io.BytesIO(b"MZ\x90\x00cmd.exe"), "doc.pdf")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["ok"])
        self.assertTrue(data["extension_mismatch"])

        bad = self.client.post("/api/scan-file", data={}, content_type="multipart/form-data")
        self.assertEqual(bad.status_code, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
