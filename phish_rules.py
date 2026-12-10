from __future__ import annotations

from typing import Any, Dict, List, Tuple

WEIGHTS = {
    # High-confidence red flags
    "has_ip_in_host": 35,
    "brand_impersonation": 24,
    "domain_like_in_subdomain": 20,
    "has_at_symbol": 18,
    "is_shortener": 18,
    "has_nonstandard_port": 14,
    "suspicious_tld": 12,
    "has_punycode": 16,
    "domain_like_in_path": 10,
    "double_slash_in_path": 8,
    "fragment_present": 4,

    # Structural / lexical risk signals
    "num_subdomains": 3.5,
    "num_hyphens": 2.5,
    "digits_ratio_host": 20,
    "digits_ratio_path": 5,
    "pct_encoded_ratio": 25,
    "keyword_hits": 6.5,
    "num_params": 2,
    "path_length": 0.05,
    "query_length": 0.06,
    "url_length": 0.03,
    "host_length": 0.12,
    "tld_length": 1.5,
    "scheme_https": -6,
}

CAPS = {
    "num_subdomains": 8,
    "num_hyphens": 15,
    "digits_ratio_host": 1.0,
    "digits_ratio_path": 1.0,
    "pct_encoded_ratio": 1.0,
    "keyword_hits": 6,
    "num_params": 15,
    "path_length": 400,
    "query_length": 500,
    "url_length": 2000,
    "host_length": 255,
    "tld_length": 24,
    "scheme_https": 1,
}

PRIMARY_SIGNALS = [
    "has_ip_in_host",
    "brand_impersonation",
    "domain_like_in_subdomain",
    "is_shortener",
    "suspicious_tld",
    "has_punycode",
    "has_at_symbol",
    "has_nonstandard_port",
    "num_subdomains",
    "num_hyphens",
    "keyword_hits",
    "digits_ratio_host",
    "pct_encoded_ratio",
]

EXPLANATIONS = {
    "has_ip_in_host": "Host is a raw IPv4 address instead of a registered domain.",
    "brand_impersonation": "Known brand name appears inside a deceptive domain or subdomain.",
    "domain_like_in_subdomain": "Subdomain mimics an external domain (e.g., brand.com.attacker.tld).",
    "domain_like_in_path": "Path or query contains a domain-like string (possible redirect/spoof).",
    "is_shortener": "URL uses a link-shortening service that hides the final destination.",
    "suspicious_tld": "Top-level domain is frequently abused in phishing campaigns.",
    "has_punycode": "Punycode ('xn--') detected in host (possible IDN homograph attack).",
    "has_at_symbol": "'@' symbol present in URL (can obscure true destination host).",
    "has_nonstandard_port": "Non-standard network port specified in URL.",
    "double_slash_in_path": "Double slashes found in path (common redirect/obfuscation pattern).",
    "fragment_present": "URL fragment present; sometimes used to disguise payload state.",
    "num_subdomains": "Unusually deep subdomain nesting.",
    "num_hyphens": "Multiple hyphens in host (common lookalike domain pattern).",
    "digits_ratio_host": "Host contains a high ratio of numeric digits.",
    "digits_ratio_path": "Path contains many numeric digits.",
    "pct_encoded_ratio": "Percent-encoded characters in path/query (potential obfuscation).",
    "keyword_hits": "Contains high-risk credential/account phishing keywords.",
    "num_params": "Excessive query parameters.",
    "path_length": "Path is unusually long.",
    "query_length": "Query string is unusually long.",
    "url_length": "Overall URL length is abnormally long.",
    "host_length": "Hostname is unusually long.",
    "tld_length": "Unusually long top-level domain.",
    "scheme_https": "HTTPS encryption in use (reduces baseline transport risk).",
}


def _cap(name: str, value: float) -> float:
    return min(float(value), CAPS.get(name, float(value)))


def _weighted(name: str, value: float) -> float:
    w = WEIGHTS.get(name, 0.0)
    v = _cap(name, value)
    return w * v


def score_from_features(feats: Dict[str, Any]) -> Tuple[int, List[Dict[str, Any]]]:
    raw_score = 0.0
    contributions: List[Dict[str, Any]] = []

    for name, weight in WEIGHTS.items():
        val = float(feats.get(name, 0))
        contrib = _weighted(name, val)
        if contrib != 0:
            contributions.append({
                "feature": name,
                "value": round(val, 4) if isinstance(val, float) and not val.is_integer() else int(val) if float(val).is_integer() else val,
                "weight": weight,
                "contribution": round(contrib, 2),
                "why": EXPLANATIONS.get(name, name.replace("_", " ").capitalize()),
            })
        raw_score += contrib

    calibrated = max(0.0, min(100.0, raw_score))
    score = int(round(calibrated))

    contributions.sort(key=lambda x: abs(x["contribution"]), reverse=True)
    return score, contributions[:8]


def label_from_score(score: int) -> str:
    if score >= 60:
        return "Phishing"
    if score >= 40:
        return "Suspicious"
    return "Legitimate"
