from pathlib import Path
import os

import joblib
import pandas as pd
import kagglehub
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from url_features import extract_url_features


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
MODEL_DIR = BASE_DIR / "models"
DATA_DIR.mkdir(exist_ok=True)
MODEL_DIR.mkdir(exist_ok=True)
MODEL_PATH = MODEL_DIR / "phishing_url_model.joblib"
DEFAULT_DATASET_PATH = DATA_DIR / "phishing_site_urls.csv"
KAGGLE_DATASET_HANDLE = "taruntiwarihp/phishing-site-urls"

URL_COLUMN_CANDIDATES = ["URL", "url", "Url", "domain", "Domain"]
LABEL_COLUMN_CANDIDATES = ["Label", "label", "Class", "class", "Result", "result", "Type", "type"]
POSITIVE_LABELS = {"bad", "phishing", "malicious", "1", 1, True, "true"}
NEGATIVE_LABELS = {"good", "legitimate", "benign", "0", 0, False, "false"}
DEFAULT_MAX_ROWS = 120_000


def resolve_dataset_path() -> Path:
    if DEFAULT_DATASET_PATH.exists():
        return DEFAULT_DATASET_PATH

    downloaded_dir = Path(kagglehub.dataset_download(KAGGLE_DATASET_HANDLE))
    csv_files = sorted(downloaded_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(
            "Downloaded Kaggle dataset, but no CSV file was found."
        )
    return csv_files[0]


def pick_column(columns: list[str], candidates: list[str], kind: str) -> str:
    for candidate in candidates:
        if candidate in columns:
            return candidate
    raise KeyError(f"Could not find a {kind} column. Available columns: {columns}")


def normalize_label(value):
    if pd.isna(value):
        return None
    lowered = str(value).strip().lower()
    if lowered in {str(item).lower() for item in POSITIVE_LABELS}:
        return 1
    if lowered in {str(item).lower() for item in NEGATIVE_LABELS}:
        return 0
    return None


def load_kaggle_dataset(max_rows: int | None = DEFAULT_MAX_ROWS):
    dataset_path = resolve_dataset_path()
    dataframe = pd.read_csv(dataset_path)
    url_column = pick_column(dataframe.columns.tolist(), URL_COLUMN_CANDIDATES, "URL")
    label_column = pick_column(dataframe.columns.tolist(), LABEL_COLUMN_CANDIDATES, "label")

    dataframe = dataframe[[url_column, label_column]].copy()
    dataframe.columns = ["url", "label"]
    dataframe["label"] = dataframe["label"].map(normalize_label)
    dataframe["url"] = dataframe["url"].astype(str).str.strip()
    dataframe = dataframe.dropna(subset=["label"])
    dataframe = dataframe[dataframe["url"] != ""]
    dataframe = dataframe.drop_duplicates(subset=["url"]).reset_index(drop=True)

    if max_rows and len(dataframe) > max_rows:
        class_counts = dataframe["label"].value_counts()
        fractions = class_counts / len(dataframe)
        sampled_parts = []
        rows_allocated = 0

        for label, count in class_counts.items():
            target_rows = max(1, int(round(max_rows * fractions[label])))
            rows_allocated += target_rows
            sampled_parts.append(
                dataframe[dataframe["label"] == label].sample(
                    n=min(target_rows, count),
                    random_state=42,
                )
            )

        if rows_allocated > max_rows:
            overflow = rows_allocated - max_rows
            sampled_parts[0] = sampled_parts[0].iloc[:-overflow]

        dataframe = pd.concat(sampled_parts, ignore_index=True).sample(
            frac=1.0, random_state=42
        ).reset_index(drop=True)

    rows = [extract_url_features(url) for url in dataframe["url"]]
    labels = dataframe["label"].astype(int).tolist()
    return rows, labels, dataset_path


def main():
    max_rows_value = os.getenv("PHISHING_MAX_ROWS", str(DEFAULT_MAX_ROWS)).strip().lower()
    max_rows = None if max_rows_value in {"", "none", "all"} else int(max_rows_value)
    rows, labels, dataset_path = load_kaggle_dataset(max_rows=max_rows)
    feature_names = list(rows[0].keys())
    X = [[row[name] for name in feature_names] for row in rows]
    y = labels

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=260,
        max_depth=22,
        min_samples_leaf=1,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced_subsample",
        min_samples_split=4,
    )
    model.fit(X_train, y_train)

    predictions = model.predict(X_test)
    print(classification_report(y_test, predictions, target_names=["legitimate", "phishing"]))
    print("Confusion matrix:")
    print(confusion_matrix(y_test, predictions))

    artifact = {
        "model": model,
        "feature_names": feature_names,
        "dataset_path": str(dataset_path),
        "sample_count": len(rows),
    }
    joblib.dump(artifact, MODEL_PATH)
    print(f"Saved model to: {MODEL_PATH}")


if __name__ == "__main__":
    main()
