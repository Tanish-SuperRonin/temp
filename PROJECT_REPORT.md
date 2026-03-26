# Phishing Website Detection System

## Project Report

## 1. Title
**Phishing Website Detection System Using Machine Learning and Content-Aware Risk Analysis**

## 2. Abstract
Phishing attacks trick users into revealing passwords, financial details, and personal information by imitating legitimate websites. This project presents a phishing website detection system built as a standalone Flask web application. The system combines a machine learning model trained on URL-based lexical and structural features with a lightweight webpage content scanner that analyzes live HTML signals such as login forms, external form actions, suspicious phrases, and brand mismatches.

The core classifier is a `RandomForestClassifier` trained on the Kaggle dataset `taruntiwarihp/phishing-site-urls`. The deployed system does not rely only on model output. It also applies safety policies for trusted domains and high-risk overrides for clearly suspicious indicators such as IP-based URLs, deceptive special characters, suspicious TLDs, and known URL shorteners. This hybrid design makes the system more practical for presentation and demo use because it combines statistical learning with interpretable detection rules.

## 3. Problem Statement
Phishing websites are designed to look trustworthy while stealing credentials or sensitive data. Manual detection is unreliable because many malicious URLs mimic legitimate brands closely. Traditional blacklist-based methods also fail against newly created phishing domains. Therefore, there is a need for an automated system that can:

- analyze a URL before a user opens it,
- estimate the probability that it is phishing,
- inspect webpage content when available,
- present a clear safe/unsafe decision to the user.

## 4. Project Objectives
The main objectives of this project are:

- build a phishing detection system using machine learning,
- extract meaningful URL features from raw links,
- combine model prediction with content-based webpage inspection,
- provide a simple web interface for interactive analysis,
- generate a risk score and safe score for the user,
- keep the system lightweight and easy to retrain.

## 5. Technology Stack

- **Backend:** Flask 3.1.3
- **Machine Learning:** scikit-learn 1.7.2
- **Model Serialization:** joblib 1.5.2
- **Data Processing:** pandas 2.3.3
- **Dataset Access:** kagglehub 1.0.0
- **Web Fetching:** requests 2.33.0
- **HTML Parsing:** BeautifulSoup4 4.14.2
- **Frontend:** HTML, CSS, JavaScript

## 6. Project Structure

```text
phishing_website_detection_system/
|
|-- app.py
|-- train_model.py
|-- retrain_model.py
|-- url_features.py
|-- content_scanner.py
|-- requirements.txt
|-- models/
|   `-- phishing_url_model.joblib
|-- static/
|   |-- style.css
|   `-- script.js
`-- templates/
    `-- index.html
```

## 7. System Overview
The system works in three layers:

1. **URL Feature Extraction Layer**
   Raw URLs are converted into numerical features such as URL length, suspicious keywords, subdomain depth, entropy, and use of IP addresses.

2. **Machine Learning Classification Layer**
   A Random Forest model predicts the phishing probability based on those engineered URL features.

3. **Hybrid Risk Adjustment Layer**
   The application applies rule-based policy adjustments and optionally scans live webpage content to refine the final decision.

This makes the system a **hybrid detector** rather than a pure ML classifier.

## 8. Dataset Used
The system is trained using the Kaggle dataset:

`taruntiwarihp/phishing-site-urls`

### Dataset Handling in This Project
- If `data\phishing_site_urls.csv` exists, it is used directly.
- Otherwise, `train_model.py` attempts to download the dataset through `kagglehub`.
- The current saved model artifact was trained using **120,000 samples**.
- After preprocessing and sampling, the class distribution in the trained dataset was:
  - Legitimate: **92,958**
  - Phishing: **27,042**
- This means the dataset is somewhat imbalanced, so the model uses `class_weight="balanced_subsample"`.

## 9. Data Preprocessing Pipeline
The training script performs the following preprocessing steps:

- detects the correct URL and label columns from multiple possible column names,
- normalizes labels into binary form:
  - `0` = legitimate
  - `1` = phishing
- removes rows with missing labels,
- strips empty URLs,
- removes duplicate URLs,
- optionally samples up to `120000` rows for faster training,
- preserves approximate class proportions during sampling,
- converts each URL into a feature dictionary using `extract_url_features()`.

## 10. URL Feature Engineering
The project uses **25 handcrafted URL features**. These features capture lexical, structural, and heuristic phishing patterns.

### Extracted Features
- `url_length`
- `hostname_length`
- `path_length`
- `query_length`
- `dot_count`
- `hyphen_count`
- `slash_count`
- `special_char_count`
- `digit_ratio`
- `has_ip_address`
- `uses_https`
- `subdomain_count`
- `suspicious_word_hits`
- `query_param_count`
- `path_depth`
- `has_port`
- `has_fragment`
- `has_at_symbol`
- `has_double_slash_redirect`
- `percent_encoded_count`
- `has_punycode`
- `shortener_hint`
- `suspicious_tld`
- `brand_misuse`
- `entropy`

### Why These Features Matter
- **Suspicious keywords** such as `login`, `verify`, `secure`, and `password` often appear in phishing URLs.
- **Deep subdomain chains** can be used to hide fake brand names.
- **IP-based URLs** are frequently suspicious because legitimate services usually use standard domains.
- **Entropy** helps detect random or obfuscated strings.
- **Digit ratio**, **special characters**, and **query complexity** capture artificially constructed URLs.
- **Brand misuse** identifies cases where known brands appear in suspicious subdomains.

## 11. Machine Learning Model
The trained model stored in `models\phishing_url_model.joblib` is:

- **Model type:** `RandomForestClassifier`
- **Number of trees (`n_estimators`):** 260
- **Maximum depth (`max_depth`):** 22
- **Minimum samples split:** 4
- **Minimum samples leaf:** 1
- **Class weighting:** `balanced_subsample`
- **Random state:** 42
- **Parallel training:** `n_jobs=-1`

### Why Random Forest Was a Good Choice
Random Forest is a strong fit for this project because:

- it handles nonlinear feature interactions well,
- it works effectively with mixed numeric and binary handcrafted features,
- it is robust to noise,
- it provides stable performance without heavy tuning,
- it supports feature importance analysis.

## 12. Important Features in the Trained Model
Based on the saved trained model, the most influential URL features were:

| Rank | Feature | Importance |
|---|---|---:|
| 1 | `suspicious_word_hits` | 0.1190 |
| 2 | `digit_ratio` | 0.1110 |
| 3 | `path_length` | 0.1001 |
| 4 | `entropy` | 0.0986 |
| 5 | `dot_count` | 0.0883 |
| 6 | `url_length` | 0.0874 |
| 7 | `hostname_length` | 0.0758 |
| 8 | `special_char_count` | 0.0659 |
| 9 | `slash_count` | 0.0597 |
| 10 | `path_depth` | 0.0446 |

### Interpretation
These results show that the model relies most on:

- phishing-related wording in the URL,
- numeric density,
- long or complex paths,
- irregular character patterns,
- overall structural complexity.

## 13. Training and Evaluation
The model was evaluated by reproducing the same train/test split logic used in the project:

- **Training split:** 80%
- **Testing split:** 20%
- **Split strategy:** stratified
- **Random state:** 42

### Measured Test Performance
- **Accuracy:** 90.3875%
- **Precision (phishing class):** 78.8572%
- **Recall (phishing class):** 78.3469%
- **F1-score (phishing class):** 78.6012%

### Confusion Matrix

```text
[[17456  1136]
 [ 1171  4237]]
```

### Interpretation of the Confusion Matrix
- **17,456** legitimate URLs were correctly identified.
- **4,237** phishing URLs were correctly identified.
- **1,136** legitimate URLs were incorrectly flagged as phishing.
- **1,171** phishing URLs were incorrectly labeled as legitimate.

This is a good result for a lightweight lexical model, though the false negative count shows that URL-only detection still has limitations.

## 14. Hybrid Detection Beyond the ML Model
The deployed web application adds two more intelligence layers beyond the Random Forest output.

### 14.1 Policy-Based Risk Adjustments
In `app.py`, the raw phishing probability from the model is adjusted using domain-aware rules.

#### Safe-domain adjustments
If the URL belongs to a trusted domain and avoids strong suspicious signals, the risk can be capped very low.

Example:
- `https://github.com/login`
  - raw model phishing probability: about **0.7909**
  - adjusted risk after trusted-domain rules: **0.08**

This shows that the app intentionally avoids over-penalizing well-known legitimate domains that contain words like `login`.

#### High-risk overrides
Risk is increased aggressively for cases such as:
- IP-based URLs,
- `@` symbol usage,
- redirect-like double slashes,
- suspicious TLD plus suspicious words,
- suspicious brand misuse,
- shortener domains,
- non-HTTPS URLs with phishing terms.

This rule layer improves practical usability by correcting some obvious edge cases.

### 14.2 Live Webpage Content Scanning
In `content_scanner.py`, the system optionally fetches page content and scores it using HTML-based heuristics.

#### Content signals examined
- phishing phrases in visible text,
- presence of password fields,
- forms on non-HTTPS pages,
- forms submitting to external domains,
- unusually many hidden fields,
- multiple iframes,
- JavaScript redirects,
- obfuscated script patterns such as `eval()` or `unescape()`,
- visible brand name mismatch with the current hostname,
- suspicious link text pointing to unrelated hosts.

#### Content score output
The scanner returns:
- `content_risk`
- `content_confidence`
- signal list
- summary statistics for forms, iframes, hidden fields, and brand visibility

If content is available, the app combines URL risk and content risk using a weighted score. If content is unavailable, it falls back to URL-only mode.

## 15. End-to-End Application Workflow

1. User enters a URL in the web interface.
2. Frontend sends the URL to `/predict`.
3. Backend extracts the 25 URL features.
4. The Random Forest model produces a phishing probability.
5. Policy rules adjust the raw probability.
6. The system attempts live webpage content scanning.
7. URL risk and content risk are combined when possible.
8. The app returns:
   - prediction (`Safe` or `Unsafe`)
   - risk score
   - safe score
   - analysis mode

## 16. Web Interface
The interface is intentionally simple for demonstration:

- one URL input box,
- one analyze button,
- sample buttons for safe and phishing-like test URLs,
- a result card showing safe score and classification.

The frontend is implemented with:
- `templates/index.html`
- `static/script.js`
- `static/style.css`

This keeps the project easy to present and easy to extend.

## 17. Example Detection Behavior

### Example 1: Legitimate URL
`https://github.com/login`

- Raw model score is relatively high because the URL contains `login`, which is a common phishing keyword.
- Trusted-domain logic recognizes `github.com` as legitimate.
- Final result becomes low risk.

### Example 2: Phishing-like URL
`http://paypal.security.verify-user.top/login.php?session=8821`

- Contains brand-like wording (`paypal`)
- Uses suspicious words (`verify`, `login`)
- Uses a suspicious TLD (`.top`)
- Uses non-HTTPS
- Has a deceptive subdomain pattern

The system assigns a high phishing probability and classifies it as unsafe.

## 18. Strengths of the Project

- combines machine learning with explainable heuristics,
- uses both URL structure and webpage content,
- supports retraining with a public dataset,
- lightweight enough to run locally,
- practical for live demos and academic presentation,
- modular codebase with clear separation of concerns.

## 19. Limitations

- the model is mainly lexical and URL-based, so sophisticated phishing pages may evade detection,
- the trusted-domain list is manually defined and limited,
- content scanning depends on successful HTTP access and HTML availability,
- pages requiring JavaScript rendering are not fully analyzed,
- the current UI does not expose detailed reasons or feature-level explanations to the user,
- the training dataset is imbalanced,
- the final system output is influenced by hand-tuned heuristics, not only the ML model.

## 20. Future Enhancements

- add DNS and WHOIS-based features such as domain age and registrar patterns,
- use page screenshot analysis or logo matching,
- support JavaScript-rendered pages using a headless browser,
- add explanation panels showing the main reasons behind each decision,
- compare multiple models such as XGBoost, LightGBM, and neural approaches,
- calibrate probabilities more carefully,
- log predictions for later monitoring and continuous retraining,
- expose REST APIs for integration with browsers or security tools.

## 21. Conclusion
This project demonstrates a practical phishing website detection system that goes beyond a basic machine learning classifier. It extracts structured URL features, trains a Random Forest model, and enhances predictions with policy rules and webpage content scanning. On the reproduced test split, the URL model achieved about **90.39% accuracy**, showing that lightweight lexical feature engineering can still be effective. At the same time, the project realistically acknowledges that phishing detection benefits from hybrid logic and domain knowledge, which is reflected in the app design.

Overall, this system is suitable for:
- academic mini-project presentation,
- machine learning demonstration,
- cybersecurity awareness prototype,
- further extension into a more advanced phishing defense platform.

## 22. Presentation Talking Points
For a classroom or viva presentation, the project can be explained in this order:

1. Introduce phishing as a cybersecurity problem.
2. Explain why blacklist-only detection is insufficient.
3. Present the hybrid idea: URL model + content scanner + policy rules.
4. Show the 25 URL features.
5. Explain why Random Forest was selected.
6. Present evaluation metrics and confusion matrix.
7. Demo one safe URL and one phishing-like URL.
8. Discuss strengths, limitations, and future improvements.

## 23. Files Most Relevant to the Report
- `train_model.py` - training pipeline and model building
- `url_features.py` - feature engineering logic
- `content_scanner.py` - webpage content risk analysis
- `app.py` - inference flow and decision logic
- `models/phishing_url_model.joblib` - saved trained artifact
