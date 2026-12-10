from __future__ import annotations

import math
import re
import urllib.parse as urlparse
from collections import Counter
from typing import Any, Dict

import tldextract

SUSPICIOUS_TLDS = {
    # Commonly abused, free or cheap / historically problematic TLDs
    "zip", "mov", "top", "xyz", "club", "info", "cn", "ru", "tk", "ml", "ga", "cf", "gq",
    "work", "wang", "rest", "country", "stream", "download", "loan", "men", "party",
    "click", "cam", "kim", "mom", "date", "link", "cfd", "sbs", "icu", "buzz",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "tiny.cc", "soo.gd", "s.id", "lnkd.in", "rb.gy",
}

PHISH_KEYWORDS = {
    "login", "signin", "verify", "update", "secure", "bank", "wallet",
    "password", "account", "confirm", "billing", "invoice", "unlock",
    "support", "helpdesk", "pay", "payment", "mfa", "2fa", "otp", "security",
    "alert", "suspend", "recover",
}

IMPERSONATED_BRANDS = {
    "paypal", "microsoft", "google", "apple", "amazon", "netflix", "facebook",
    "instagram", "whatsapp", "chase", "wellsfargo", "bankofamerica", "citibank",
    "hsbc", "barclays", "sbi", "hdfc", "icici", "binance", "coinbase",
    "dropbox", "docusign", "adobe", "linkedin", "github", "steam",
}

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def normalize_url(url: str) -> str:
    """Ensure scheme exists, drop default ports, and normalize the URL."""
    url = (url or "").strip()
    if not url:
        return url
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url

    parsed = urlparse.urlsplit(url)
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc
    path = parsed.path or "/"
    query = parsed.query
    fragment = ""  # ignore fragment in normalized output

    hostname = netloc
    if ":" in netloc and not netloc.endswith("]"):
        host, port = netloc.rsplit(":", 1)
        if (scheme == "http" and port == "80") or (scheme == "https" and port == "443"):
            hostname = host

    return urlparse.urlunsplit((scheme, hostname, path, query, fragment))


def url_from_request(data: dict) -> str:
    for key in ("url", "u", "link"):
        if key in data:
            return str(data[key])
    return ""


def _is_ipv4(host: str) -> bool:
    if not host:
        return False
    if IPV4_RE.match(host):
        parts = host.split(".")
        return all(0 <= int(p) <= 255 for p in parts)
    return False


def _digits_ratio(s: str) -> float:
    if not s:
        return 0.0
    digits = sum(c.isdigit() for c in s)
    return digits / max(1, len(s))


def _pct_encoded_ratio(s: str) -> float:
    if not s:
        return 0.0
    pct = s.count("%")
    return pct / max(1, len(s))


def _has_punycode(host: str) -> bool:
    return host.startswith("xn--") or ".xn--" in host


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def extract_features(url: str) -> Dict[str, Any]:
    """
    Extract URL-based structural, lexical, and domain features for phishing detection.
    Returns a dict of primitive features that scoring can consume.
    """
    parsed = urlparse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    port = parsed.port

    ext = tldextract.extract(host)
    subdomain = (ext.subdomain or "").lower()
    domain_name = (ext.domain or "").lower()
    registered_domain = (ext.top_domain_under_public_suffix or "").lower()
    tld = ext.suffix.split(".")[-1].lower() if ext.suffix else ""

    feats: Dict[str, Any] = {}
    feats["scheme_https"] = int(scheme == "https")
    feats["url_length"] = len(url)
    feats["host_length"] = len(host)
    feats["path_length"] = len(path)
    feats["query_length"] = len(query)
    feats["fragment_present"] = int(bool(fragment))

    feats["num_dots"] = host.count(".")
    feats["num_hyphens"] = host.count("-")
    feats["num_subdomains"] = max(0, feats["num_dots"] - 1) if not _is_ipv4(host) else 0

    feats["has_at_symbol"] = int("@" in url)
    feats["double_slash_in_path"] = int("//" in path.strip("/"))
    feats["has_ip_in_host"] = int(_is_ipv4(host))
    feats["has_punycode"] = int(_has_punycode(host))
    feats["has_nonstandard_port"] = int(port is not None and port not in (80, 443))

    feats["digits_ratio_host"] = round(_digits_ratio(host), 4)
    feats["digits_ratio_path"] = round(_digits_ratio(path), 4)
    feats["pct_encoded_ratio"] = round(_pct_encoded_ratio(path + "?" + query), 4)
    feats["host_entropy"] = _shannon_entropy(host)

    feats["suspicious_tld"] = int(tld in SUSPICIOUS_TLDS) if tld else 0
    feats["is_shortener"] = int(registered_domain in URL_SHORTENERS)

    lowered_full = (subdomain + "." + domain_name + "/" + path + "?" + query).lower()
    lowered_path_query = (path + "?" + query).lower()
    feats["keyword_hits"] = sum(1 for k in PHISH_KEYWORDS if k in lowered_full)

    # Brand or domain-like spoofing inside subdomain (e.g. paypal.com.verify.example.com)
    brand_in_sub = any(b in subdomain for b in IMPERSONATED_BRANDS) and (domain_name not in IMPERSONATED_BRANDS)
    brand_with_hyphen_domain = (
        any(b in domain_name for b in IMPERSONATED_BRANDS)
        and domain_name not in IMPERSONATED_BRANDS
    )
    feats["brand_impersonation"] = int(brand_in_sub or brand_with_hyphen_domain)
    feats["domain_like_in_subdomain"] = int(bool(re.search(r"(?:^|\.)[a-z0-9-]+\.(?:com|net|org|co|in|io)(?:\.|$)", subdomain)))
    feats["domain_like_in_path"] = int(bool(re.search(r"[a-z0-9-]+\.[a-z]{2,}", lowered_path_query)))

    feats["num_params"] = lowered_path_query.count("&") + (1 if ("=" in lowered_path_query) else 0)
    feats["tld_length"] = len(tld)
    feats["has_tld"] = int(bool(tld))

    # String metadata for explanations & UI
    feats["host"] = host
    feats["registered_domain"] = registered_domain
    feats["subdomain"] = subdomain
    feats["tld"] = tld
    feats["scheme"] = scheme
    return feats
