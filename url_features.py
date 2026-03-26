import math
import re
from collections import Counter
from urllib.parse import parse_qs, urlparse


SUSPICIOUS_WORDS = {
    "login",
    "verify",
    "account",
    "secure",
    "update",
    "signin",
    "banking",
    "confirm",
    "wallet",
    "bonus",
    "gift",
    "password",
    "recover",
    "unlock",
    "support",
    "ebayisapi",
    "webscr",
}

SHORTENER_HINTS = {"bit.ly", "tinyurl", "goo.gl", "t.co", "is.gd", "rb.gy"}
SUSPICIOUS_TLDS = {".xyz", ".top", ".buzz", ".zip", ".click", ".shop", ".info", ".live"}
BRAND_WORDS = {"paypal", "microsoft", "google", "apple", "amazon", "bank", "netflix", "instagram"}
TRUSTED_DOMAINS = {
    "github.com",
    "google.com",
    "accounts.google.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "amazon.in",
    "amazon.co.uk",
    "linkedin.com",
    "adobe.com",
    "coursera.org",
    "paypal.com",
    "netflix.com",
    "spotify.com",
    "openai.com",
    "chatgpt.com",
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "x.com",
    "twitter.com",
    "youtube.com",
    "gmail.com",
    "yahoo.com",
    "outlook.com",
}


def _normalize_url(url: str) -> str:
    url = url.strip()
    if not re.match(r"^[a-zA-Z]+://", url):
        url = "http://" + url
    return url


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def extract_url_features(url: str) -> dict:
    normalized = _normalize_url(url)
    try:
        parsed = urlparse(normalized)
    except ValueError:
        normalized = normalized.replace("[", "%5B").replace("]", "%5D")
        parsed = urlparse(normalized)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    try:
        parsed_port = parsed.port
    except ValueError:
        parsed_port = None

    has_ip_address = 1 if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", hostname or "") else 0
    uses_https = 1 if parsed.scheme.lower() == "https" else 0
    subdomain_count = max(len(hostname.split(".")) - 2, 0) if hostname else 0
    suspicious_word_hits = sum(1 for word in SUSPICIOUS_WORDS if word in normalized.lower())
    special_char_count = sum(1 for char in normalized if char in "@-_=%")
    percent_encoded_count = normalized.count("%")
    digit_count = sum(char.isdigit() for char in normalized)
    digit_ratio = digit_count / max(len(normalized), 1)
    query_param_count = len(parse_qs(query, keep_blank_values=True))
    path_depth = len([part for part in path.split("/") if part])
    has_port = 1 if parsed_port else 0
    has_fragment = 1 if parsed.fragment else 0
    has_at_symbol = 1 if "@" in normalized else 0
    has_double_slash_redirect = 1 if "://" in normalized and "//" in normalized.split("://", 1)[1] else 0
    has_punycode = 1 if "xn--" in hostname else 0
    shortener_hint = 1 if any(hostname == hint or hostname.endswith("." + hint) for hint in SHORTENER_HINTS) else 0
    suspicious_tld = 1 if any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0
    brand_misuse = 1 if subdomain_count > 1 and any(word in hostname for word in BRAND_WORDS) else 0

    return {
        "url_length": len(normalized),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": normalized.count("."),
        "hyphen_count": normalized.count("-"),
        "slash_count": normalized.count("/"),
        "special_char_count": special_char_count,
        "digit_ratio": digit_ratio,
        "has_ip_address": has_ip_address,
        "uses_https": uses_https,
        "subdomain_count": subdomain_count,
        "suspicious_word_hits": suspicious_word_hits,
        "query_param_count": query_param_count,
        "path_depth": path_depth,
        "has_port": has_port,
        "has_fragment": has_fragment,
        "has_at_symbol": has_at_symbol,
        "has_double_slash_redirect": has_double_slash_redirect,
        "percent_encoded_count": percent_encoded_count,
        "has_punycode": has_punycode,
        "shortener_hint": shortener_hint,
        "suspicious_tld": suspicious_tld,
        "brand_misuse": brand_misuse,
        "entropy": _shannon_entropy(normalized),
    }


def build_explanation(features: dict, probability: float) -> list[str]:
    reasons = []

    if features["has_ip_address"]:
        reasons.append("The URL uses an IP address instead of a normal domain.")
    if not features["uses_https"]:
        reasons.append("The URL is not using HTTPS.")
    if features["has_at_symbol"]:
        reasons.append("The URL contains an '@' symbol, which is often used to disguise the destination.")
    if features["has_double_slash_redirect"]:
        reasons.append("The URL contains an extra '//' after the domain, which can indicate redirection tricks.")
    if features["suspicious_word_hits"] >= 2:
        reasons.append("The URL contains multiple phishing-related words like login, verify, or secure.")
    if features["subdomain_count"] >= 3:
        reasons.append("The domain uses many subdomains, which is common in deceptive URLs.")
    if features["suspicious_tld"]:
        reasons.append("The domain uses a top-level domain often seen in suspicious campaigns.")
    if features["brand_misuse"]:
        reasons.append("A well-known brand name appears inside a deep subdomain pattern.")
    if features["shortener_hint"]:
        reasons.append("The link appears to use a shortening service, hiding the final destination.")
    if features["digit_ratio"] > 0.12:
        reasons.append("The URL contains an unusual amount of numeric characters.")
    if features["entropy"] > 4.2:
        reasons.append("The character pattern looks unusually random or obfuscated.")

    if not reasons:
        if probability < 0.35:
            reasons.append("The URL structure looks mostly normal based on lexical phishing indicators.")
        else:
            reasons.append("The model found some moderate-risk patterns even though no single strong indicator dominated.")

    return reasons


def is_trusted_domain(hostname: str) -> bool:
    hostname = (hostname or "").lower().strip(".")
    return any(hostname == domain or hostname.endswith("." + domain) for domain in TRUSTED_DOMAINS)


def is_shortener_domain(hostname: str) -> bool:
    hostname = (hostname or "").lower().strip(".")
    return any(hostname == domain or hostname.endswith("." + domain) for domain in SHORTENER_HINTS)
