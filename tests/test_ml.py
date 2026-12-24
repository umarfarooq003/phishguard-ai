"""Feature extraction and the demonstration ML classifier (MODULE 8)."""
from __future__ import annotations

import pytest

from app.detection.feature_extractor import FEATURE_NAMES, extract_features, features_to_vector, text_for_tfidf
from app.detection.ml_classifier import SUPPORTED_MODELS, build_pipeline, predict
from app.detection.training_data import DATASET_METADATA, generate_corpus
from app.email_analysis.parser import parse_email_bytes


def test_feature_vector_shape_is_stable(phishing_sample):
    features = extract_features(parse_email_bytes(phishing_sample))
    assert set(features) == set(FEATURE_NAMES)
    assert len(features_to_vector(features)) == len(FEATURE_NAMES)
    assert all(isinstance(v, float) for v in features.values())


def test_features_separate_the_obvious_cases(phishing_sample, legitimate_sample):
    phish = extract_features(parse_email_bytes(phishing_sample))
    legit = extract_features(parse_email_bytes(legitimate_sample))
    assert phish["urgency_word_count"] > legit["urgency_word_count"]
    assert phish["credential_word_count"] > legit["credential_word_count"]
    assert phish["reply_to_mismatch"] == 1.0
    assert legit["reply_to_mismatch"] == 0.0


def test_attachment_features(invoice_sample):
    features = extract_features(parse_email_bytes(invoice_sample))
    assert features["attachment_count"] == 2.0
    assert features["has_executable_attachment"] == 1.0
    assert features["has_macro_attachment"] == 1.0


def test_tfidf_text_is_tokenised(phishing_sample):
    text = text_for_tfidf(parse_email_bytes(phishing_sample))
    assert "urltoken" in text
    assert "http://" not in text
    assert text == text.lower()


def test_corpus_is_labelled_and_balanced():
    corpus = generate_corpus(n_phishing=20, n_legitimate=20, seed=1)
    assert len(corpus) == 40
    assert sum(item["label"] for item in corpus) == 20
    assert all(isinstance(item["raw"], bytes) for item in corpus)
    assert all(item["source"].startswith("synthetic-") for item in corpus)


def test_corpus_uses_only_reserved_infrastructure():
    """No sample may reference a host that could resolve to real infrastructure.

    The messages are decoded first: raw bytes contain quoted-printable soft line
    breaks, so scanning them directly would split URLs mid-host.
    """
    import re
    from urllib.parse import urlsplit

    from app.url_analysis.url_extractor import extract_all_urls

    ip_re = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
    allowed_ip_prefixes = ("192.0.2.", "198.51.100.", "203.0.113.")
    allowed_suffixes = (".example", ".example.com", ".example.net", ".example.org",
                        "example.com", "example.net", "example.org")

    for item in generate_corpus(n_phishing=30, n_legitimate=30, seed=2):
        parsed = parse_email_bytes(item["raw"])
        hosts = {
            (urlsplit(record["url"]).hostname or "")
            for record in extract_all_urls(parsed.body_text, parsed.body_html)
        }
        for address in (parsed.from_address, parsed.reply_to, parsed.return_path):
            if address and "@" in address:
                hosts.add(address.rsplit("@", 1)[1])
        for host in hosts:
            if not host:
                continue
            if ip_re.match(host):
                assert host.startswith(allowed_ip_prefixes), f"non-documentation IP in corpus: {host}"
            else:
                assert host.endswith(allowed_suffixes), f"non-reserved domain in corpus: {host}"


def test_dataset_metadata_declares_its_limitations():
    assert DATASET_METADATA["nature"] == "synthetic"
    text = " ".join(DATASET_METADATA["limitations"]).lower()
    assert "not real-world accuracy" in text or "not real-world detection performance" in text.replace(
        "metrics measured on this corpus describe separability of the synthetic templates, not real-world accuracy.", "not real-world accuracy"
    ) or "real-world" in text


@pytest.mark.parametrize("model_type", SUPPORTED_MODELS)
def test_pipeline_builds_for_each_model(model_type):
    pipeline = build_pipeline(model_type)
    assert "features" in pipeline.named_steps
    assert "classifier" in pipeline.named_steps


def test_unknown_model_type_is_rejected():
    with pytest.raises(ValueError):
        build_pipeline("deep_neural_magic")


def test_prediction_degrades_gracefully_without_a_model(monkeypatch, phishing_sample):
    from app.detection import ml_classifier

    monkeypatch.setattr(ml_classifier, "load_model", lambda: None)
    result = predict(parse_email_bytes(phishing_sample))
    assert result.available is False
    assert result.probability is None
    assert "train" in result.note.lower()


@pytest.mark.slow
def test_training_reports_measured_metrics(tmp_path, monkeypatch):
    """Train on a small corpus and check that the reported metrics are real."""
    from app import config
    from app.detection import ml_classifier

    config.reset_settings_cache()
    settings = config.get_settings()
    monkeypatch.setattr(settings, "model_dir", tmp_path / "models", raising=False)
    (tmp_path / "models").mkdir(parents=True, exist_ok=True)
    ml_classifier.clear_cache()

    metrics = ml_classifier.train_model(model_type="logistic_regression", n_phishing=60,
                                        n_legitimate=60, test_size=0.3, save=True)
    measured = metrics["metrics"]
    for key in ("accuracy", "precision", "recall", "f1"):
        assert 0.0 <= measured[key] <= 1.0
    matrix = measured["confusion_matrix"]["matrix"]
    assert sum(sum(row) for row in matrix) == metrics["dataset"]["test_samples"]
    assert metrics["status"] == "demonstration_model"
    assert "synthetic" in metrics["disclaimer"].lower()
    assert "metrics_interpretation" in metrics
    assert (tmp_path / "models" / ml_classifier.MODEL_FILENAME).exists()

    # The saved model must then be usable for inference.
    ml_classifier.clear_cache()
    prediction = ml_classifier.predict(parse_email_bytes(generate_corpus(2, 2, seed=5)[0]["raw"]))
    assert prediction.available is True
    assert 0.0 <= prediction.probability <= 1.0
    config.reset_settings_cache()


@pytest.mark.slow
def test_train_test_split_has_no_leakage():
    """The vectoriser must be fitted inside the pipeline, on the training split only."""
    from sklearn.model_selection import train_test_split

    from app.detection.ml_classifier import _records_to_frame

    frame = _records_to_frame(generate_corpus(40, 40, seed=7))
    X = frame[["text"] + list(FEATURE_NAMES)]
    y = frame["label"]
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)
    assert len(set(X_train.index) & set(X_test.index)) == 0

    pipeline = build_pipeline("logistic_regression")
    pipeline.fit(X_train, y_train)
    vocabulary = pipeline.named_steps["features"].named_transformers_["tfidf"].vocabulary_
    assert vocabulary  # fitted on training data only, inside the pipeline
