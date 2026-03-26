from __future__ import annotations

from collections import Counter
import re
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from url_features import BRAND_WORDS, is_shortener_domain, is_trusted_domain


HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0 Safari/537.36"
    )
}
TIMEOUT_SECONDS = 6
PHISHING_TEXT_HINTS = {
    "verify your account",
    "confirm your identity",
    "update your payment",
    "your account has been suspended",
    "login to continue",
    "urgent action required",
    "unusual activity",
    "banking",
    "claim your reward",
    "free gift",
    "limited time",
    "password expired",
}


def fetch_page_content(url: str) -> dict:
    normalized_url = url if "://" in url else "https://" + url
    try:
        response = requests.get(
            normalized_url,
            headers=HEADERS,
            timeout=TIMEOUT_SECONDS,
            allow_redirects=True,
        )
        content_type = response.headers.get("Content-Type", "")
        if "text/html" not in content_type.lower():
            return {
                "available": False,
                "error": f"Unsupported content type: {content_type or 'unknown'}",
                "final_url": response.url,
                "html": "",
            }

        return {
            "available": True,
            "error": None,
            "final_url": response.url,
            "html": response.text[:1_500_000],
        }
    except requests.RequestException as exc:
        return {
            "available": False,
            "error": str(exc),
            "final_url": normalized_url,
            "html": "",
        }


def _count_brand_mentions(text: str) -> Counter:
    lowered = text.lower()
    counts = Counter()
    for brand in BRAND_WORDS:
        if brand in lowered:
            counts[brand] += lowered.count(brand)
    return counts


def score_page_content(url: str) -> dict:
    fetch_result = fetch_page_content(url)
    if not fetch_result["available"]:
        return {
            "content_available": False,
            "content_risk": None,
            "content_confidence": 0.0,
            "error": fetch_result["error"],
        }

    final_url = fetch_result["final_url"]
    soup = BeautifulSoup(fetch_result["html"], "html.parser")
    parsed = urlparse(final_url)
    hostname = (parsed.hostname or "").lower()
    title = (soup.title.get_text(" ", strip=True) if soup.title else "").lower()
    page_text = soup.get_text(" ", strip=True).lower()
    forms = soup.find_all("form")
    inputs = soup.find_all("input")
    password_inputs = [node for node in inputs if (node.get("type") or "").lower() == "password"]
    hidden_inputs = [node for node in inputs if (node.get("type") or "").lower() == "hidden"]
    iframes = soup.find_all("iframe")
    scripts = soup.find_all("script")
    anchors = soup.find_all("a", href=True)

    risk = 0.0
    reasons = []

    phishing_phrase_hits = sum(1 for phrase in PHISHING_TEXT_HINTS if phrase in page_text)
    if phishing_phrase_hits:
        risk += min(0.24, phishing_phrase_hits * 0.07)
        reasons.append("phishing_phrases")

    if password_inputs:
        risk += 0.16
        reasons.append("password_form")

    if forms and not parsed.scheme.startswith("https"):
        risk += 0.20
        reasons.append("non_https_form")

    external_form_actions = 0
    for form in forms:
        action = (form.get("action") or "").strip()
        if not action:
            continue
        target_url = urljoin(final_url, action)
        target_host = (urlparse(target_url).hostname or "").lower()
        if target_host and target_host != hostname:
            external_form_actions += 1
    if external_form_actions:
        risk += min(0.24, external_form_actions * 0.12)
        reasons.append("external_form_action")

    if len(hidden_inputs) >= 8:
        risk += 0.06
        reasons.append("many_hidden_inputs")

    if len(iframes) >= 2:
        risk += 0.10
        reasons.append("iframes")

    js_redirects = 0
    suspicious_script_terms = 0
    for script in scripts:
        body = (script.get_text(" ", strip=True) or "").lower()
        if "window.location" in body or "location.replace" in body:
            js_redirects += 1
        if "eval(" in body or "fromcharcode" in body or "unescape(" in body:
            suspicious_script_terms += 1
    if js_redirects:
        risk += min(0.14, js_redirects * 0.07)
        reasons.append("js_redirect")
    if suspicious_script_terms:
        risk += min(0.16, suspicious_script_terms * 0.08)
        reasons.append("obfuscated_script")

    brand_mentions = _count_brand_mentions(f"{title} {page_text[:8000]}")
    visible_brand = brand_mentions.most_common(1)[0][0] if brand_mentions else None
    if visible_brand and visible_brand not in hostname and not is_trusted_domain(hostname):
        risk += 0.26
        reasons.append("brand_mismatch")

    if is_shortener_domain(hostname):
        risk += 0.18
        reasons.append("shortener_domain")

    suspicious_anchor_count = 0
    for anchor in anchors[:200]:
        href = anchor.get("href", "")
        target_url = urljoin(final_url, href)
        target_host = (urlparse(target_url).hostname or "").lower()
        anchor_text = anchor.get_text(" ", strip=True).lower()
        if visible_brand and visible_brand in anchor_text and target_host and visible_brand not in target_host:
            suspicious_anchor_count += 1
    if suspicious_anchor_count:
        risk += min(0.16, suspicious_anchor_count * 0.04)
        reasons.append("brand_link_mismatch")

    if is_trusted_domain(hostname) and parsed.scheme == "https":
        risk = max(0.0, risk - 0.18)

    risk = max(0.0, min(1.0, risk))
    confidence = min(1.0, 0.35 + 0.08 * len(reasons) + 0.05 * bool(forms))

    return {
        "content_available": True,
        "content_risk": risk,
        "content_confidence": round(confidence, 3),
        "signals": reasons,
        "final_url": final_url,
        "summary": {
            "forms": len(forms),
            "password_inputs": len(password_inputs),
            "hidden_inputs": len(hidden_inputs),
            "iframes": len(iframes),
            "external_form_actions": external_form_actions,
            "phishing_phrase_hits": phishing_phrase_hits,
            "visible_brand": visible_brand,
        },
        "error": None,
    }
