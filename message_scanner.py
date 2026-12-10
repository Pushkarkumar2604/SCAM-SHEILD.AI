from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from phish_features import extract_features, normalize_url
from phish_rules import label_from_score, score_from_features

PATTERNS: List[Tuple[str, str, int]] = [
    (r"\burgent\b|\bimmediately\b|\bact now\b|\bwithin 24 hours\b|\bfinal warning\b", "High-pressure urgency language", 15),
    (r"\baccount blocked\b|\baccount suspended\b|\baccount restricted\b|\bunauthorized login\b", "Account suspension or security threat", 25),
    (r"\botp\b|\bpassword\b|\bupi pin\b|\bcvv\b|\bpin number\b|\bseed phrase\b", "Requests sensitive credentials or OTP/PIN", 22),
    (r"\blottery\b|\bprize\b|\byou won\b|\blucky draw\b|\bcongratulations\b", "Lottery or prize scam indicators", 24),
    (r"\bupdate kyc\b|\bverify your account\b|\bkyc expired\b|\bconfirm your identity\b|\bre-?verify\b", "Fake KYC / account verification lure", 24),
    (r"\bsend money\b|\btransfer money\b|\bclaim refund\b|\bprocessing fee\b|\bgift card\b", "Direct financial / refund payment lure", 18),
    (r"\bclick here\b|\bclick the link\b|\btap below\b|\blogin below\b", "Call-to-action urging link click", 10),
    (r"\bbank officer\b|\bpolice officer\b|\bcustomer care\b|\btech support\b|\birs\b|\btax department\b", "Authority or support impersonation", 14),
    (r"\banydesk\b|\bteamviewer\b|\bquick assist\b|\bscreen share\b", "Remote desktop takeover tool requested", 24),
    (r"\battached invoice\b|\bpending payment\b|\bwire transfer\b", "Invoice or payment fraud phrasing", 14),
]

SHORTENER_HOST_RE = re.compile(r"\b(bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd|ow\.ly)\b", re.I)
URL_EXTRACT_RE = re.compile(r"https?://[^\s<>'\"]+|www\.[^\s<>'\"]+", re.I)


def analyze_message(message: str) -> Dict[str, Any]:
    score = 0
    signals: List[Dict[str, Any]] = []

    for pattern, description, weight in PATTERNS:
        if re.search(pattern, message, re.IGNORECASE):
            score += weight
            signals.append({
                "feature": description,
                "weight": weight,
            })

    raw_urls = URL_EXTRACT_RE.findall(message)
    cleaned_urls = []
    seen = set()
    for raw in raw_urls:
        trimmed = raw.rstrip(".,;:!?)")
        if trimmed and trimmed not in seen:
            seen.add(trimmed)
            cleaned_urls.append(trimmed)

    url_analyses: List[Dict[str, Any]] = []
    max_url_score = 0

    if cleaned_urls:
        score += 12
        signals.append({
            "feature": f"Contains {len(cleaned_urls)} embedded web link(s)",
            "weight": 12,
        })

        for raw_url in cleaned_urls[:10]:
            norm = normalize_url(raw_url)
            feats = extract_features(norm)
            u_score, u_signals = score_from_features(feats)
            u_label = label_from_score(u_score)
            max_url_score = max(max_url_score, u_score)
            url_analyses.append({
                "raw": raw_url,
                "url": norm,
                "score": u_score,
                "label": u_label,
                "top_signals": [s["feature"] for s in u_signals[:3]],
            })

    if SHORTENER_HOST_RE.search(message):
        score += 18
        signals.append({
            "feature": "Contains a shortened URL hiding final destination",
            "weight": 18,
        })

    if max_url_score >= 60:
        score += 25
        signals.append({
            "feature": f"Embedded URL flagged as Phishing (URL score {max_url_score}/100)",
            "weight": 25,
        })
    elif max_url_score >= 40:
        score += 14
        signals.append({
            "feature": f"Embedded URL flagged as Suspicious (URL score {max_url_score}/100)",
            "weight": 14,
        })

    score = min(score, 100)

    if score >= 50:
        label = "High Risk"
        recommendation = "Do not click any links, reply, or share OTPs/credentials. Block and report the sender."
    elif score >= 25:
        label = "Suspicious"
        recommendation = "Verify the sender independently through an official phone number or website before acting."
    else:
        label = "Low Risk"
        recommendation = "No major social-engineering or scam indicators detected. Remain cautious with unexpected links."

    return {
        "score": score,
        "label": label,
        "signals": signals,
        "recommendation": recommendation,
        "urls_found": cleaned_urls,
        "url_analyses": url_analyses,
    }
