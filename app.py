from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, jsonify, render_template, request
import joblib

from content_scanner import score_page_content
from url_features import extract_url_features, is_shortener_domain, is_trusted_domain


BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "phishing_url_model.joblib"

app = Flask(__name__)
artifact = joblib.load(MODEL_PATH)
model = artifact["model"]
feature_names = artifact["feature_names"]
if hasattr(model, "n_jobs"):
    model.n_jobs = 1


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/health")
def health():
    return jsonify({"status": "ok", "model_path": str(MODEL_PATH.name)})


def apply_policy_adjustments(url: str, features: dict, base_risk: float) -> float:
    parsed = urlparse(url if "://" in url else "https://" + url)
    hostname = (parsed.hostname or "").lower()
    adjusted_risk = base_risk

    if (
        is_trusted_domain(hostname)
        and features["uses_https"]
        and not features["has_ip_address"]
        and not features["has_at_symbol"]
        and not features["has_double_slash_redirect"]
        and not features["suspicious_tld"]
        and not features["shortener_hint"]
        and not features["has_punycode"]
    ):
        adjusted_risk = min(adjusted_risk, 0.08)

    if is_shortener_domain(hostname):
        adjusted_risk = max(adjusted_risk, 0.65)

    if features["has_ip_address"]:
        adjusted_risk = max(adjusted_risk, 0.90)

    if features["has_at_symbol"] or features["has_double_slash_redirect"]:
        adjusted_risk = max(adjusted_risk, 0.85)

    if features["suspicious_tld"] and features["suspicious_word_hits"] >= 1:
        adjusted_risk = max(adjusted_risk, 0.88)

    if features["brand_misuse"] and not is_trusted_domain(hostname):
        adjusted_risk = max(adjusted_risk, 0.80)

    if not features["uses_https"] and features["suspicious_word_hits"] >= 1:
        adjusted_risk = max(adjusted_risk, 0.75)

    return max(0.0, min(1.0, adjusted_risk))


def combine_risk_scores(url_risk: float, content_result: dict) -> tuple[float, str]:
    if not content_result["content_available"] or content_result["content_risk"] is None:
        return url_risk, "url_only"

    content_risk = float(content_result["content_risk"])
    content_confidence = float(content_result["content_confidence"])
    content_weight = min(0.45, max(0.20, content_confidence * 0.40))
    url_weight = 1.0 - content_weight
    combined = (url_risk * url_weight) + (content_risk * content_weight)
    return max(0.0, min(1.0, combined)), "url_plus_content"


@app.route("/predict", methods=["POST"])
def predict():
    payload = request.get_json(silent=True) or request.form
    url = (payload.get("url") or "").strip()

    if not url:
        return jsonify({"error": "Please enter a URL to analyze."}), 400

    features = extract_url_features(url)
    feature_vector = [features[name] for name in feature_names]
    url_risk = float(model.predict_proba([feature_vector])[0][1])
    url_risk = apply_policy_adjustments(url, features, url_risk)
    content_result = score_page_content(url)
    phishing_probability, analysis_mode = combine_risk_scores(url_risk, content_result)

    is_safe = phishing_probability < 0.5

    return jsonify(
        {
            "url": url,
            "prediction": "Safe" if is_safe else "Unsafe",
            "risk_score": round(phishing_probability * 100, 2),
            "safe_score": round((1 - phishing_probability) * 100, 2),
            "analysis_mode": analysis_mode,
        }
    )


if __name__ == "__main__":
    app.run(debug=True)
