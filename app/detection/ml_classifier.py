"""MODULE 8 (part 3) - lightweight scikit-learn phishing classifier.

Design notes
------------
* Two feature channels: engineered numeric features (see ``feature_extractor``)
  and a TF-IDF view of the text. Both are combined inside a single
  ``Pipeline`` so the vectoriser is fitted on the training split only - this is
  what prevents train/test leakage.
* Training and inference share one feature-extraction code path, so the features
  cannot drift between the two.
* Metrics are always measured on a held-out stratified test split and are
  written to ``models/model_metadata.json`` together with the dataset
  description. Nothing is reported that was not measured.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import get_settings
from app.detection.feature_extractor import FEATURE_NAMES, extract_features, text_for_tfidf
from app.email_analysis.parser import ParsedEmail, parse_email_bytes
from app.utils.logging import get_logger
from app.utils.timestamps import utc_now_iso

logger = get_logger("detection.ml")

MODEL_FILENAME = "phishing_model.joblib"
METADATA_FILENAME = "model_metadata.json"
MODEL_VERSION = "demo-v1"

SUPPORTED_MODELS = ("logistic_regression", "random_forest")


@dataclass
class Prediction:
    available: bool
    probability: Optional[float]
    label: Optional[str]
    model_version: Optional[str]
    model_type: Optional[str]
    note: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "available": self.available,
            "probability": self.probability,
            "label": self.label,
            "model_version": self.model_version,
            "model_type": self.model_type,
            "note": self.note,
        }


def model_paths() -> Tuple[Path, Path]:
    settings = get_settings()
    return settings.model_dir / MODEL_FILENAME, settings.model_dir / METADATA_FILENAME


# --------------------------------------------------------------------------- #
# Dataset assembly
# --------------------------------------------------------------------------- #
def _records_to_frame(records: List[Dict[str, Any]]):
    import pandas as pd

    from app.email_analysis.html_analyzer import analyze_html
    from app.url_analysis.url_analyzer import analyze_url
    from app.url_analysis.url_extractor import extract_all_urls

    rows: List[Dict[str, Any]] = []
    for record in records:
        raw = record["raw"] if isinstance(record["raw"], bytes) else str(record["raw"]).encode("utf-8")
        parsed: ParsedEmail = parse_email_bytes(raw, record.get("source", "corpus"))
        html_result = analyze_html(parsed.body_html, parsed.body_text)
        url_records = extract_all_urls(parsed.body_text, parsed.body_html)
        url_analyses = [
            analyze_url(r["url"], r.get("anchor_text"), r.get("source_location", "body")) for r in url_records
        ]
        features = extract_features(
            parsed,
            url_analyses=url_analyses,
            html_form_count=int(html_result["observations"].get("form_count", 0)),
            html_text=html_result.get("text"),
        )
        row: Dict[str, Any] = dict(features)
        row["text"] = text_for_tfidf(parsed, html_result.get("text"))
        row["label"] = int(record["label"])
        row["source"] = record.get("source", "")
        rows.append(row)
    return pd.DataFrame(rows)


def build_dataset(n_phishing: int = 220, n_legitimate: int = 220, seed: int = 20260101):
    """Build the training DataFrame from the labelled synthetic corpus."""
    from app.detection.training_data import generate_corpus

    corpus = generate_corpus(n_phishing=n_phishing, n_legitimate=n_legitimate, seed=seed)
    frame = _records_to_frame(corpus)
    logger.info("built dataset: %d rows, %d phishing", len(frame), int(frame["label"].sum()))
    return frame


# --------------------------------------------------------------------------- #
# Pipeline
# --------------------------------------------------------------------------- #
def build_pipeline(model_type: str = "random_forest"):
    from sklearn.compose import ColumnTransformer
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    if model_type not in SUPPORTED_MODELS:
        raise ValueError(f"Unsupported model_type '{model_type}'. Expected one of {SUPPORTED_MODELS}.")

    preprocessor = ColumnTransformer(
        transformers=[
            (
                "tfidf",
                TfidfVectorizer(
                    max_features=3000, ngram_range=(1, 2), min_df=2, sublinear_tf=True, strip_accents="unicode"
                ),
                "text",
            ),
            ("numeric", StandardScaler(with_mean=False), list(FEATURE_NAMES)),
        ],
        remainder="drop",
        sparse_threshold=1.0,
    )

    if model_type == "logistic_regression":
        classifier = LogisticRegression(max_iter=2000, class_weight="balanced", C=1.0, random_state=42)
    else:
        classifier = RandomForestClassifier(
            n_estimators=200, max_depth=None, min_samples_leaf=2, class_weight="balanced",
            n_jobs=-1, random_state=42,
        )
    return Pipeline([("features", preprocessor), ("classifier", classifier)])


# --------------------------------------------------------------------------- #
# Training
# --------------------------------------------------------------------------- #
def train_model(model_type: str = "random_forest", test_size: float = 0.25,
                n_phishing: int = 220, n_legitimate: int = 220, seed: int = 20260101,
                save: bool = True) -> Dict[str, Any]:
    """Train, evaluate on a held-out split and (optionally) persist the model."""
    import joblib
    from sklearn.metrics import (
        accuracy_score,
        classification_report,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )
    from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split

    from app.detection.training_data import DATASET_METADATA

    frame = build_dataset(n_phishing=n_phishing, n_legitimate=n_legitimate, seed=seed)
    feature_columns = ["text"] + list(FEATURE_NAMES)
    X = frame[feature_columns]
    y = frame["label"].astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=42, stratify=y
    )

    pipeline = build_pipeline(model_type)
    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)
    try:
        y_proba = pipeline.predict_proba(X_test)[:, 1]
        roc_auc = float(roc_auc_score(y_test, y_proba))
    except Exception:
        roc_auc = None

    cv_mean = cv_std = None
    try:
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        scores = cross_val_score(build_pipeline(model_type), X, y, cv=cv, scoring="f1")
        cv_mean, cv_std = float(scores.mean()), float(scores.std())
    except Exception as exc:  # pragma: no cover
        logger.warning("cross-validation skipped: %s", exc)

    matrix = confusion_matrix(y_test, y_pred).tolist()
    metrics: Dict[str, Any] = {
        "model_type": model_type,
        "model_version": MODEL_VERSION,
        "trained_at": utc_now_iso(),
        "dataset": {
            **DATASET_METADATA,
            "total_samples": int(len(frame)),
            "phishing_samples": int(y.sum()),
            "legitimate_samples": int(len(y) - y.sum()),
            "train_samples": int(len(X_train)),
            "test_samples": int(len(X_test)),
            "test_size": test_size,
            "seed": seed,
        },
        "metrics": {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
            "cv_f1_mean": round(cv_mean, 4) if cv_mean is not None else None,
            "cv_f1_std": round(cv_std, 4) if cv_std is not None else None,
            "confusion_matrix": {
                "labels": ["legitimate", "phishing"],
                "matrix": matrix,
                "true_negative": matrix[0][0] if matrix else None,
                "false_positive": matrix[0][1] if matrix else None,
                "false_negative": matrix[1][0] if len(matrix) > 1 else None,
                "true_positive": matrix[1][1] if len(matrix) > 1 else None,
            },
        },
        "classification_report": classification_report(
            y_test, y_pred, target_names=["legitimate", "phishing"], zero_division=0, output_dict=True
        ),
        "feature_names": list(FEATURE_NAMES),
        "status": "demonstration_model",
        "disclaimer": (
            "Trained on a labelled SYNTHETIC corpus generated by this repository. The metrics above were "
            "measured on a held-out split of that synthetic data and describe template separability, not "
            "real-world detection performance. Retrain on vetted real mail before operational use."
        ),
        "metrics_interpretation": (
            "Scores on this corpus sit at or near 1.0. That is expected and is itself a finding: both "
            "classes are generated from templates written by the same author, so the vocabulary and "
            "structure of each class are learnable almost exactly. A near-perfect score here is evidence "
            "that the DATASET is easy, not that the detector is good. Treat these numbers as a check that "
            "the training/evaluation pipeline works end to end (no leakage, stratified split, "
            "cross-validated), and expect substantially lower and more variable scores on real mail."
        ),
        "how_to_retrain_on_real_data": (
            "Replace app.detection.training_data.generate_corpus with a loader that yields "
            "{'raw': <rfc822 bytes>, 'label': 0|1} from your own vetted corpus, then run "
            "'python -m app.detection.ml_classifier --train'. The feature pipeline is unchanged, so no "
            "other code needs editing."
        ),
    }

    if save:
        model_path, metadata_path = model_paths()
        model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"pipeline": pipeline, "feature_names": list(FEATURE_NAMES), "version": MODEL_VERSION},
                    model_path)
        metadata_path.write_text(json.dumps(metrics, indent=2, default=str), encoding="utf-8")
        metrics["model_path"] = str(model_path)
        metrics["metadata_path"] = str(metadata_path)
        logger.info("model saved to %s (f1=%.3f)", model_path, metrics["metrics"]["f1"])
    return metrics


# --------------------------------------------------------------------------- #
# Inference
# --------------------------------------------------------------------------- #
_CACHE: Dict[str, Any] = {"bundle": None, "mtime": None}


def load_model() -> Optional[Dict[str, Any]]:
    model_path, _ = model_paths()
    if not model_path.exists():
        return None
    mtime = model_path.stat().st_mtime
    if _CACHE["bundle"] is not None and _CACHE["mtime"] == mtime:
        return _CACHE["bundle"]
    try:
        import joblib

        bundle = joblib.load(model_path)
        _CACHE["bundle"] = bundle
        _CACHE["mtime"] = mtime
        return bundle
    except Exception as exc:
        logger.error("failed to load model: %s", exc)
        return None


def load_metadata() -> Optional[Dict[str, Any]]:
    _, metadata_path = model_paths()
    if not metadata_path.exists():
        return None
    try:
        return json.loads(metadata_path.read_text(encoding="utf-8"))
    except Exception:
        return None


def clear_cache() -> None:
    _CACHE["bundle"] = None
    _CACHE["mtime"] = None


def predict(parsed: ParsedEmail, url_analyses: Optional[List[Dict[str, Any]]] = None,
            html_form_count: int = 0, html_text: Optional[str] = None,
            threshold: float = 0.5) -> Prediction:
    """Score one parsed email. Never raises: an unavailable model is reported."""
    bundle = load_model()
    if bundle is None:
        return Prediction(
            available=False, probability=None, label=None, model_version=None, model_type=None,
            note="No trained model found. Run 'python -m app.detection.ml_classifier --train' or "
                 "scripts/setup.sh to train the demonstration model.",
        )
    try:
        import pandas as pd

        features = extract_features(parsed, url_analyses=url_analyses,
                                    html_form_count=html_form_count, html_text=html_text)
        row = dict(features)
        row["text"] = text_for_tfidf(parsed, html_text)
        frame = pd.DataFrame([row])[["text"] + list(FEATURE_NAMES)]
        pipeline = bundle["pipeline"]
        probability = float(pipeline.predict_proba(frame)[0][1])
        model_type = type(pipeline.named_steps["classifier"]).__name__
        return Prediction(
            available=True,
            probability=round(probability, 4),
            label="phishing" if probability >= threshold else "legitimate",
            model_version=bundle.get("version", MODEL_VERSION),
            model_type=model_type,
            note="Demonstration model trained on synthetic data. The score is one input to the risk "
                 "assessment and is never sufficient on its own to declare an email malicious.",
        )
    except Exception as exc:
        logger.error("prediction failed: %s", exc)
        return Prediction(
            available=False, probability=None, label=None, model_version=None, model_type=None,
            note=f"Prediction failed: {exc}",
        )


def _main() -> None:  # pragma: no cover - CLI entry point
    import argparse

    parser = argparse.ArgumentParser(description="Train the PhishGuard AI demonstration classifier.")
    parser.add_argument("--train", action="store_true", help="train and save the model")
    parser.add_argument("--model", default="random_forest", choices=list(SUPPORTED_MODELS))
    parser.add_argument("--phishing", type=int, default=220)
    parser.add_argument("--legitimate", type=int, default=220)
    parser.add_argument("--compare", action="store_true", help="train both model types and report metrics")
    args = parser.parse_args()

    if args.compare:
        for model_type in SUPPORTED_MODELS:
            result = train_model(model_type=model_type, n_phishing=args.phishing,
                                 n_legitimate=args.legitimate, save=False)
            print(f"\n=== {model_type} ===")
            print(json.dumps(result["metrics"], indent=2))
        return
    if args.train or True:
        result = train_model(model_type=args.model, n_phishing=args.phishing, n_legitimate=args.legitimate)
        print(json.dumps({"model": result["model_type"], **result["metrics"]}, indent=2))
        print("\n" + result["disclaimer"])


if __name__ == "__main__":  # pragma: no cover
    _main()
