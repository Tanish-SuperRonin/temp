# Phishing Website Detection System

A standalone Flask web app that predicts whether a URL looks legitimate or phishing using a machine learning model trained on URL structure and lexical signals.

## Features

- URL input form with instant phishing analysis
- Hybrid detection using URL features plus live webpage content scanning
- Risk score and safe score
- Training script wired to the Kaggle dataset `taruntiwarihp/phishing-site-urls`
- Lightweight stack using Flask and scikit-learn

## Project Structure

```text
phishing_website_detection_system/
|
|-- app.py
|-- train_model.py
|-- url_features.py
|-- requirements.txt
|-- models/
|-- static/
|   |-- style.css
|   `-- script.js
`-- templates/
    `-- index.html
```

## How to Run

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python retrain_model.py
python app.py
```

Then open `http://127.0.0.1:5000`

## Dataset

This project trains on the Kaggle dataset:
`https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls`

Training behavior:

- If `data\phishing_site_urls.csv` exists, it will be used directly.
- Otherwise, `train_model.py` will try to download the dataset through `kagglehub`.
- By default, training uses up to `120000` rows for faster iteration.
- To train on the full dataset, set:

```powershell
$env:PHISHING_MAX_ROWS="all"
python retrain_model.py
```

## Sample URLs

- Legitimate: `https://www.github.com/login`
- Phishing-like: `http://paypal.security.verify-user.top/login.php?session=8821`
