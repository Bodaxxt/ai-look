"""Dataset audit and classical-ML training for Sprint 4.

scikit-learn is a training-only dependency. The exported artifact is bounded
JSON consumed by ml_triage.py with the standard library only.
"""
from __future__ import annotations

import collections
import hashlib
import json
import math
import random
import re
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ml_triage import MLTriage, normalize_ml_text

DATASET_ID = "PentesterFlow/OffsecCyber"
DATASET_REVISION = "e2aa04114f466659701cf999dfa27a2ebf7054ef"
DATASET_FILES = {
    "train.jsonl": "d6971b0d5eb9d17a69314ad4c3040441da0dff10104406f26d402cda66f5269c",
    "valid.jsonl": "ed1f6bdb95e3121c381d7388a577b0d9dce8b11d056c51a933cdce98083fbd66",
    "test.jsonl": "994d921d52080aa44dede5b8c96b165d47e9d2704420f5aa4281f23cb11bbcb8",
    "manifest.json": "2b20795d8cb8401cd14f12e2f3c60d1e4e1c40dfc14727c6bc99105fe0c056b3",
    "README.md": "5f38dd088dd4caf7ce7ffecfa1ee2764ad75f75dc531de9b3f3279af44f2a6af",
    "LICENSE": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
}
SPLITS = ("train", "valid", "test")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_dataset(data_dir: str | Path) -> dict[str, Any]:
    """Download the pinned public dataset revision and verify SHA-256."""
    root = Path(data_dir)
    root.mkdir(parents=True, exist_ok=True) if not root.is_symlink() else None
    files = {}
    for name, expected in DATASET_FILES.items():
        destination = root / name
        if not destination.is_file() or sha256_file(destination) != expected:
            url = (
                f"https://huggingface.co/datasets/{DATASET_ID}/resolve/"
                f"{DATASET_REVISION}/{name}"
            )
            request = urllib.request.Request(url, headers={"User-Agent": "ai-look-sprint4"})
            with urllib.request.urlopen(request, timeout=120) as response:
                destination.write_bytes(response.read())
        actual = sha256_file(destination)
        if actual != expected:
            raise ValueError(f"SHA-256 mismatch for {name}: {actual} != {expected}")
        files[name] = {"bytes": destination.stat().st_size, "sha256": actual}
    return {"dataset": DATASET_ID, "revision": DATASET_REVISION, "files": files}


def load_rows(data_dir: str | Path) -> dict[str, list[dict[str, Any]]]:
    root = Path(data_dir)
    result = {}
    for split in SPLITS:
        path = root / f"{split}.jsonl"
        if not path.is_file():
            raise FileNotFoundError(f"dataset split not found: {path}")
        result[split] = [json.loads(line) for line in path.open(encoding="utf-8")]
    return result


def row_text(row: dict[str, Any], mode: str = "both", *, normalize_cve: bool = True) -> str:
    roles = ("user",) if mode == "user" else ("user", "assistant")
    text = "\n".join(
        str(message.get("content", ""))
        for message in row.get("messages", [])
        if message.get("role") in roles
    )
    return normalize_ml_text(text) if normalize_cve else text


def _normalized_hash(row: dict[str, Any]) -> str:
    text = row_text(row).lower()
    text = re.sub(r"https?://\S+|\b\d+(?:\.\d+)?\b", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return hashlib.sha256(text.encode()).hexdigest()


def audit_dataset(data_dir: str | Path) -> dict[str, Any]:
    root = Path(data_dir)
    rows_by_split = load_rows(root)
    audit: dict[str, Any] = {
        "dataset": DATASET_ID,
        "revision": DATASET_REVISION,
        "license_distribution": "Apache-2.0 (dataset card/LICENSE); underlying sources are mixed and require source-specific review before redistribution/commercial use",
        "authoritative_ground_truth": False,
        "warning": "class, CWE, CVSS and severity are dataset annotations; a large share is synthetic/backfilled and must be verified against authoritative advisories.",
        "files": {},
        "splits": {},
        "cross_split_overlap": {},
    }
    for name in DATASET_FILES:
        path = root / name
        if path.is_file():
            audit["files"][name] = {"bytes": path.stat().st_size, "sha256": sha256_file(path)}
    hashes: dict[str, dict[str, set[str]]] = {}
    cves: dict[str, set[str]] = {}
    for split, rows in rows_by_split.items():
        exact = [hashlib.sha256(row_text(r, normalize_cve=False).encode()).hexdigest() for r in rows]
        normalized = [_normalized_hash(r) for r in rows]
        user = [hashlib.sha256(row_text(r, "user", normalize_cve=False).encode()).hexdigest() for r in rows]
        hashes[split] = {"exact": set(exact), "normalized": set(normalized), "user": set(user)}
        cves[split] = {c for r in rows for c in (r["metadata"].get("cve_ids") or [])}
        def counter(field: str) -> dict[str, int]:
            return dict(collections.Counter(str(r["metadata"].get(field)) for r in rows).most_common())
        dates = [r["metadata"].get("source_record_published") for r in rows if r["metadata"].get("source_record_published")]
        audit["splits"][split] = {
            "records": len(rows),
            "labeled_class": sum(bool(r["metadata"].get("class")) for r in rows),
            "unlabeled_class": sum(not r["metadata"].get("class") for r in rows),
            "class_backfilled": sum(bool(r["metadata"].get("class_backfilled")) for r in rows),
            "with_cwe": sum(bool(r["metadata"].get("cwe")) for r in rows),
            "with_cve": sum(bool(r["metadata"].get("cve_ids")) for r in rows),
            "unique_cve_ids": len(cves[split]),
            "cvss_zero_or_missing": sum(not r["metadata"].get("cvss_score") for r in rows),
            "negative_records": sum(bool(r["metadata"].get("is_negative")) for r in rows),
            "future_cve_flagged": sum(bool(r["metadata"].get("has_future_cve")) for r in rows),
            "exact_duplicates_within": len(rows) - len(set(exact)),
            "normalized_duplicates_within": len(rows) - len(set(normalized)),
            "user_prompt_duplicates_within": len(rows) - len(set(user)),
            "class_distribution": counter("class"),
            "source_distribution": counter("training_source"),
            "severity_distribution": counter("severity"),
            "cwe_unique": len({r["metadata"].get("cwe") for r in rows if r["metadata"].get("cwe")}),
            "published_date_records": len(dates),
            "published_date_min": min(dates) if dates else None,
            "published_date_max": max(dates) if dates else None,
        }
    for left, right in (("train", "valid"), ("train", "test"), ("valid", "test")):
        audit["cross_split_overlap"][f"{left}__{right}"] = {
            "exact_conversation": len(hashes[left]["exact"] & hashes[right]["exact"]),
            "normalized_template": len(hashes[left]["normalized"] & hashes[right]["normalized"]),
            "exact_user_prompt": len(hashes[left]["user"] & hashes[right]["user"]),
            "cve_ids": len(cves[left] & cves[right]),
        }
    return audit


def _require_sklearn():
    try:
        import sklearn  # noqa: F401
    except ImportError as exc:
        raise RuntimeError(
            "scikit-learn is required only for training; install requirements-ml.txt"
        ) from exc


def _vectorizer(kind: str = "union"):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import FeatureUnion
    word = TfidfVectorizer(
        lowercase=True, ngram_range=(1, 2), min_df=2,
        max_features=12000, sublinear_tf=True,
    )
    if kind == "word":
        return word
    char = TfidfVectorizer(
        lowercase=True, analyzer="char_wb", ngram_range=(3, 5), min_df=3,
        max_features=12000, sublinear_tf=True,
    )
    return FeatureUnion([("word", word), ("char", char)])


def _dataset(rows, label: str, mode: str, allowed: set[str] | None = None):
    pairs = []
    for row in rows:
        value = row["metadata"].get(label)
        if value and (allowed is None or value in allowed):
            pairs.append((row_text(row, mode), str(value)))
    return [x for x, _ in pairs], [y for _, y in pairs]


def _metrics(y_true, y_pred, probabilities=None, labels=None) -> dict[str, Any]:
    import numpy as np
    from sklearn.metrics import (
        accuracy_score, classification_report, confusion_matrix,
        f1_score, log_loss,
    )
    labels = list(labels or sorted(set(y_true)))
    result: dict[str, Any] = {
        "records": len(y_true),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 6),
        "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 6),
        "per_class": classification_report(
            y_true, y_pred, labels=labels, output_dict=True, zero_division=0
        ),
    }
    matrix = confusion_matrix(y_true, y_pred, labels=labels)
    pairs = []
    for i, actual in enumerate(labels):
        for j, predicted in enumerate(labels):
            if i != j and matrix[i, j]:
                pairs.append({"actual": actual, "predicted": predicted, "count": int(matrix[i, j])})
    result["top_confusions"] = sorted(pairs, key=lambda x: x["count"], reverse=True)[:15]
    if probabilities is not None:
        probabilities = np.asarray(probabilities, dtype=float)
        order = np.argsort(-probabilities, axis=1)
        label_index = {label: i for i, label in enumerate(labels)}
        for k in (3, 5):
            result[f"top{k}_accuracy"] = round(float(np.mean([
                label_index[y] in order[i, :k] for i, y in enumerate(y_true)
            ])), 6)
        clipped = np.clip(probabilities, 1e-15, 1.0)
        result["log_loss"] = round(float(-np.mean([math.log(clipped[i, label_index[y]]) for i, y in enumerate(y_true)])), 6)
        one_hot = np.zeros_like(probabilities)
        for i, y in enumerate(y_true):
            one_hot[i, label_index[y]] = 1.0
        result["brier_multiclass"] = round(float(np.mean(np.sum((probabilities - one_hot) ** 2, axis=1))), 6)
        confidence = probabilities.max(axis=1)
        correct = np.array([p == y for p, y in zip(y_pred, y_true)], dtype=float)
        ece = 0.0
        bins = []
        for low in [i / 10 for i in range(10)]:
            mask = (confidence >= low) & (confidence < low + 0.1 if low < 0.9 else confidence <= 1.0)
            if mask.sum():
                gap = abs(float(correct[mask].mean() - confidence[mask].mean()))
                ece += float(mask.mean()) * gap
                bins.append({
                    "range": [low, round(low + 0.1, 1)], "count": int(mask.sum()),
                    "mean_confidence": round(float(confidence[mask].mean()), 6),
                    "accuracy": round(float(correct[mask].mean()), 6),
                })
        result["ece_10bin"] = round(float(ece), 6)
        result["calibration_bins"] = bins
    return result


_RULES = [
    ("sqli", r"sql injection|\bsqli\b"), ("xss", r"cross[- ]site scripting|\bxss\b"),
    ("csrf", r"cross[- ]site request forgery|\bcsrf\b"),
    ("ssrf", r"server[- ]side request forgery|\bssrf\b"),
    ("cmdi", r"command injection|os command"),
    ("pathtraver", r"path traversal|directory traversal"),
    ("access_control", r"broken access control|authorization bypass|\bidor\b"),
    ("auth", r"authentication bypass|broken authentication"),
    ("deser", r"deserialization"), ("upload", r"file upload"),
    ("xxe", r"xml external entity|\bxxe\b"), ("ssti", r"template injection|\bssti\b"),
    ("redirect", r"open redirect"),
    ("info_disclosure", r"information disclosure|sensitive data exposure"),
]


def rules_baseline(rows, mode: str) -> dict[str, Any]:
    x, y = _dataset(rows, "class", mode)
    predictions = []
    for text in x:
        lowered = text.lower()
        predictions.append(next((label for label, pattern in _RULES if re.search(pattern, lowered)), "xss"))
    return _metrics(y, predictions, labels=sorted(set(y)))


def _fit_temperature(logits, y_true, labels) -> float:
    import numpy as np
    from scipy.optimize import minimize_scalar
    label_index = {label: i for i, label in enumerate(labels)}
    targets = np.array([label_index[y] for y in y_true])
    def loss(log_temperature):
        scaled = logits / math.exp(float(log_temperature))
        scaled = scaled - scaled.max(axis=1, keepdims=True)
        log_probs = scaled - np.log(np.exp(scaled).sum(axis=1, keepdims=True))
        return -float(log_probs[np.arange(len(targets)), targets].mean())
    result = minimize_scalar(loss, bounds=(-2.0, 2.0), method="bounded")
    return float(math.exp(result.x))


def _export_linear(pipeline, *, top_per_label: int, temperature: float) -> dict[str, Any]:
    """Export a truncated sparse linear TF-IDF model as safe JSON."""
    union = pipeline.named_steps["tf"]
    classifier = pipeline.named_steps["clf"]
    labels = [str(x) for x in classifier.classes_]
    coefficients = getattr(classifier, "coef_", None)
    if coefficients is None:
        coefficients = classifier.feature_log_prob_
    if coefficients.ndim == 1:
        coefficients = coefficients.reshape(1, -1)
    intercept = classifier.intercept_ if hasattr(classifier, "intercept_") else classifier.class_log_prior_
    if coefficients.shape[0] == 1 and len(labels) == 2:
        # Binary logistic regression stores one row; expand to a 2-class
        # softmax-equivalent pair so exported inference matches predict_proba.
        import numpy as np
        coefficients = np.vstack([-coefficients / 2.0, coefficients / 2.0])
        intercept = [-float(intercept[0]) / 2.0, float(intercept[0]) / 2.0]
    selected: dict[int, set[int]] = {}
    offset = 0
    vectorizers = []
    if hasattr(union, "transformer_list"):
        vectorizers = list(union.transformer_list)
    else:
        vectorizers = [("word", union)]
    feature_meta = []
    for kind, vectorizer in vectorizers:
        vocabulary = vectorizer.vocabulary_
        inverse = {index: term for term, index in vocabulary.items()}
        for local_index in range(len(vocabulary)):
            feature_meta.append((kind, inverse[local_index], float(vectorizer.idf_[local_index])))
    for label_index in range(len(labels)):
        ranked = sorted(
            range(coefficients.shape[1]),
            key=lambda i: abs(float(coefficients[label_index, i])),
            reverse=True,
        )[:top_per_label]
        for feature_index in ranked:
            selected.setdefault(feature_index, set()).add(label_index)
    features = {}
    for feature_index, label_indexes in selected.items():
        kind, term, idf = feature_meta[feature_index]
        # Word and char namespaces can contain the same string; prefix only in
        # the rare collision case by keeping the stronger namespace entry.
        key = term
        weights = {
            str(i): round(float(coefficients[i, feature_index]), 6)
            for i in label_indexes if abs(float(coefficients[i, feature_index])) >= 1e-6
        }
        if key in features and features[key]["kind"] != kind:
            existing_strength = sum(abs(v) for v in features[key]["weights"].values())
            new_strength = sum(abs(v) for v in weights.values())
            if existing_strength >= new_strength:
                continue
        features[key] = {"kind": kind, "idf": round(idf, 6), "weights": weights}
    return {
        "labels": labels,
        "intercept": [round(float(x), 6) for x in intercept],
        "temperature": round(float(temperature), 6),
        "features": features,
        "export_top_features_per_label": top_per_label,
    }


def _synthetic_fp_dataset(seed: int = 240517, records: int = 1600):
    """Documented lab-only FP data; labels are by construction, not production truth."""
    rng = random.Random(seed)
    feature_names = [
        "confidence", "evidence_count", "evidence_chars", "is_confirmed",
        "is_reopened", "severity", "has_cvss", "has_cwe", "has_parameter",
        "source_sast", "source_sca", "source_dast", "ml_confidence",
        "class_agreement", "class_known",
    ]
    x, y, groups = [], [], []
    for i in range(records):
        false_positive = i % 2 == 0
        source = rng.choice(["sast", "sca", "dast"])
        confirmed = rng.random() < (0.08 if false_positive else 0.72)
        row = {
            "confidence": rng.betavariate(2, 5) if false_positive else rng.betavariate(5, 2),
            "evidence_count": rng.random() * (0.35 if false_positive else 0.9),
            "evidence_chars": rng.random() * (0.3 if false_positive else 0.85),
            "is_confirmed": float(confirmed),
            "is_reopened": float(rng.random() < (0.02 if false_positive else 0.12)),
            "severity": rng.choice([0, .25, .5, .75, 1]),
            "has_cvss": float(rng.random() < (0.25 if false_positive else 0.65)),
            "has_cwe": float(rng.random() < (0.45 if false_positive else 0.9)),
            "has_parameter": float(rng.random() < 0.85),
            "source_sast": float(source == "sast"),
            "source_sca": float(source == "sca"),
            "source_dast": float(source == "dast"),
            "ml_confidence": rng.betavariate(2, 4) if false_positive else rng.betavariate(5, 2),
            "class_agreement": float(rng.random() < (0.3 if false_positive else 0.85)),
            "class_known": float(rng.random() < 0.9),
        }
        x.append([row[name] for name in feature_names])
        y.append(int(false_positive))
        groups.append(f"template-{i % 40}")
    return feature_names, x, y, groups


def _train_fp_model():
    import numpy as np
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import accuracy_score, brier_score_loss, f1_score, log_loss, roc_auc_score
    from sklearn.model_selection import GroupShuffleSplit
    names, x, y, groups = _synthetic_fp_dataset()
    x, y = np.array(x), np.array(y)
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=240517)
    train_idx, test_idx = next(splitter.split(x, y, groups))
    model = LogisticRegression(C=1.0, max_iter=500, class_weight="balanced")
    model.fit(x[train_idx], y[train_idx])
    probabilities = model.predict_proba(x[test_idx])[:, 1]
    predictions = (probabilities >= 0.5).astype(int)
    metrics = {
        "dataset": "synthetic lab fixture generated by construction; not production evidence",
        "records": len(y), "test_records": len(test_idx),
        "accuracy": round(float(accuracy_score(y[test_idx], predictions)), 6),
        "f1": round(float(f1_score(y[test_idx], predictions)), 6),
        "roc_auc": round(float(roc_auc_score(y[test_idx], probabilities)), 6),
        "log_loss": round(float(log_loss(y[test_idx], probabilities)), 6),
        "brier": round(float(brier_score_loss(y[test_idx], probabilities)), 6),
    }
    final = LogisticRegression(C=1.0, max_iter=500, class_weight="balanced").fit(x, y)
    artifact = {
        "intercept": round(float(final.intercept_[0]), 6),
        "weights": {name: round(float(final.coef_[0][i]), 6) for i, name in enumerate(names)},
        "experimental": True,
    }
    return artifact, metrics


def train_and_evaluate(
    data_dir: str | Path,
    output_path: str | Path,
    *,
    mode: str = "both",
    include_tree_baselines: bool = True,
    checkpoint_path: str | Path | None = None,
) -> dict[str, Any]:
    _require_sklearn()
    import numpy as np
    from scipy.sparse import vstack as sparse_vstack
    from sklearn.decomposition import TruncatedSVD
    from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.naive_bayes import ComplementNB
    from sklearn.pipeline import Pipeline
    from sklearn.svm import LinearSVC

    started = time.time()
    rows = load_rows(data_dir)
    audit = audit_dataset(data_dir)
    report: dict[str, Any] = {
        "dataset_audit": audit,
        "text_mode": mode,
        "mode_note": "user+assistant matches the dataset classification task; user-only is reported as a harder ablation. Finding triage text contains type/evidence/remediation.",
        "vectorizer_note": "TF-IDF vocabulary/IDF fitted once on the train split only and reused (cached matrices) across baselines; final classifiers are refit on train+valid. This avoids refitting vectorizers per model and keeps validation/test out of vocabulary fitting.",
        "rules_baseline_valid": {
            "user": rules_baseline(rows["valid"], "user"),
            "both": rules_baseline(rows["valid"], "both"),
        },
        "models": {},
    }

    def checkpoint() -> None:
        if checkpoint_path:
            path = Path(checkpoint_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    def make_clf(name: str):
        if name.endswith("logreg"):
            return LogisticRegression(C=4, max_iter=100, tol=2e-3, class_weight="balanced")
        if name.endswith("complement_nb"):
            return ComplementNB(alpha=0.1)
        if name.endswith("linear_svc"):
            return LinearSVC(C=0.5, class_weight="balanced", dual=False, max_iter=1000, tol=1e-3)
        raise ValueError(name)

    def indices_for(split: str, label: str, allowed: set[str] | None = None):
        idx, y = [], []
        for i, row in enumerate(rows[split]):
            value = row["metadata"].get(label)
            if value and (allowed is None or value in allowed):
                idx.append(i)
                y.append(str(value))
        return idx, y

    # Fit vectorizers once on train-split texts; cache matrices for all splits.
    print("[train-ml] fitting TF-IDF vectorizers (train split only)", flush=True)
    texts = {split: [row_text(r, mode) for r in rows[split]] for split in SPLITS}
    word_vec = _vectorizer("word")
    union_vec = _vectorizer("union")
    word_mats = {"train": word_vec.fit_transform(texts["train"])}
    union_mats = {"train": union_vec.fit_transform(texts["train"])}
    for split in ("valid", "test"):
        word_mats[split] = word_vec.transform(texts[split])
        union_mats[split] = union_vec.transform(texts[split])
    mats = {"word": word_mats, "union": union_mats}
    vecs = {"word": word_vec, "union": union_vec}

    def kind_of(name: str) -> str:
        return "union" if "word_char" in name else "word"

    def fit_eval(name, train_idx, y_train, valid_idx, y_valid):
        print(f"[train-ml] baseline {name}", flush=True)
        model_started = time.time()
        kind = kind_of(name)
        clf = make_clf(name).fit(mats[kind]["train"][train_idx], y_train)
        valid_matrix = mats[kind]["valid"][valid_idx]
        probabilities = clf.predict_proba(valid_matrix) if hasattr(clf, "predict_proba") else None
        metrics = _metrics(y_valid, clf.predict(valid_matrix), probabilities, list(clf.classes_))
        metrics["fit_seconds"] = round(time.time() - model_started, 3)
        return clf, metrics

    # Class model selection on validation only.
    class_idx = {split: indices_for(split, "class") for split in SPLITS}
    _, y_train = class_idx["train"]
    _, y_valid = class_idx["valid"]
    x_test_idx, y_test = class_idx["test"]
    x_test = [texts["test"][i] for i in x_test_idx]
    class_results, fitted = {}, {}
    for name in ("tfidf_word_logreg", "tfidf_word_complement_nb", "tfidf_word_linear_svc",
                 "tfidf_word_char_complement_nb", "tfidf_word_char_logreg"):
        clf, metrics = fit_eval(name, class_idx["train"][0], y_train, class_idx["valid"][0], y_valid)
        class_results[name] = metrics
        fitted[name] = clf
        report["models"]["class_valid"] = class_results
        checkpoint()
    if include_tree_baselines:
        print("[train-ml] tree baselines", flush=True)
        train_matrix = word_mats["train"][class_idx["train"][0]]
        valid_matrix = word_mats["valid"][class_idx["valid"][0]]
        svd = TruncatedSVD(n_components=128, random_state=240517)
        train_dense = svd.fit_transform(train_matrix)
        valid_dense = svd.transform(valid_matrix)
        for name, classifier in (
            ("tfidf_svd128_hist_gradient_boosting", HistGradientBoostingClassifier(max_iter=80, learning_rate=0.08, random_state=240517)),
            ("tfidf_svd128_random_forest", RandomForestClassifier(n_estimators=60, min_samples_leaf=2, n_jobs=-1, random_state=240517, class_weight="balanced_subsample")),
        ):
            model_started = time.time()
            classifier.fit(train_dense, y_train)
            probabilities = classifier.predict_proba(valid_dense)
            metrics = _metrics(y_valid, classifier.predict(valid_dense), probabilities, list(classifier.classes_))
            metrics["fit_seconds"] = round(time.time() - model_started, 3)
            metrics["svd_explained_variance_ratio"] = round(float(svd.explained_variance_ratio_.sum()), 6)
            class_results[name] = metrics
            checkpoint()

    # User-only ablation (word TF-IDF + Logistic Regression).
    print("[train-ml] user-only ablation", flush=True)
    ux_train, uy_train = _dataset(rows["train"], "class", "user")
    ux_valid, uy_valid = _dataset(rows["valid"], "class", "user")
    user_vec = _vectorizer("word")
    user_clf = make_clf("tfidf_word_logreg").fit(user_vec.fit_transform(ux_train), uy_train)
    user_valid_matrix = user_vec.transform(ux_valid)
    report["models"]["class_user_only_valid"] = {
        "model": "tfidf_word_logreg",
        **_metrics(uy_valid, user_clf.predict(user_valid_matrix),
                   user_clf.predict_proba(user_valid_matrix), list(user_clf.classes_)),
    }
    checkpoint()

    # CWE: only labels with enough train+valid support for a defensible top-k task.
    cwe_counts = collections.Counter()
    for split in ("train", "valid"):
        cwe_counts.update(r["metadata"].get("cwe") for r in rows[split] if r["metadata"].get("cwe"))
    allowed_cwe = {label for label, count in cwe_counts.items() if count >= 100 and label != "CWE-0"}
    cwe_idx = {split: indices_for(split, "cwe", allowed_cwe) for split in SPLITS}
    _, cy_train = cwe_idx["train"]
    _, cy_valid = cwe_idx["valid"]
    cx_test_idx, cy_test = cwe_idx["test"]
    cx_test = [texts["test"][i] for i in cx_test_idx]
    cwe_results, cwe_fitted = {}, {}
    for name in ("tfidf_word_logreg", "tfidf_word_complement_nb", "tfidf_word_linear_svc",
                 "tfidf_word_char_complement_nb", "tfidf_word_char_logreg"):
        clf, metrics = fit_eval(name, cwe_idx["train"][0], cy_train, cwe_idx["valid"][0], cy_valid)
        cwe_results[name] = metrics
        cwe_fitted[name] = clf
        report["models"]["cwe_valid"] = cwe_results
        checkpoint()
    report["cwe_task"] = {
        "minimum_train_valid_support": 100,
        "labels": sorted(allowed_cwe),
        "train_records": len(cy_train), "valid_records": len(cy_valid), "test_records": len(cy_test),
        "coverage_note": "Rows without CWE or with rare CWE labels are excluded from this sub-task; suggestions are advisory and never replace authoritative CWE.",
    }

    # Temporal ablation on rows with publication dates (mostly NVD subset), word TF-IDF.
    temporal_rows = [r for split in SPLITS for r in rows[split]
                     if r["metadata"].get("source_record_published") and r["metadata"].get("class")]
    temporal_train = [r for r in temporal_rows if str(r["metadata"]["source_record_published"])[:4] <= "2023"]
    temporal_test = [r for r in temporal_rows if str(r["metadata"]["source_record_published"])[:4] >= "2024"]
    print("[train-ml] temporal ablation", flush=True)
    if temporal_train and temporal_test:
        tx, ty = _dataset(temporal_train, "class", mode)
        ex, ey = _dataset(temporal_test, "class", mode)
        temporal_vec = _vectorizer("word")
        temporal_clf = make_clf("tfidf_word_logreg").fit(temporal_vec.fit_transform(tx), ty)
        test_matrix = temporal_vec.transform(ex)
        probabilities = temporal_clf.predict_proba(test_matrix)
        labels = list(temporal_clf.classes_)
        unseen = sorted(set(ey) - set(labels))
        if unseen:
            probabilities = np.hstack([probabilities, np.zeros((len(ey), len(unseen)))])
            labels = labels + unseen
        report["models"]["class_temporal_2024plus"] = {
            "model": "tfidf_word_logreg",
            "train_records": len(tx), "test_records": len(ex),
            **_metrics(ey, temporal_clf.predict(test_matrix), probabilities, labels),
        }
        checkpoint()

    # Temperature from train->valid fitted baselines, then final fit on train+valid.
    # LinearSVC is exportable too: coefficients + temperature-scaled softmax
    # over decision_function values, calibrated on validation.
    exportable = ["tfidf_word_logreg", "tfidf_word_complement_nb", "tfidf_word_linear_svc",
                  "tfidf_word_char_complement_nb", "tfidf_word_char_logreg"]
    selected_class_name = max(exportable, key=lambda name: class_results[name]["macro_f1"])
    selected_cwe_name = max(cwe_results, key=lambda name: cwe_results[name]["macro_f1"])
    report["selected_models"] = {"class": selected_class_name, "cwe": selected_cwe_name}

    def temperature_for(clf, kind, valid_idx, y_true):
        valid_matrix = mats[kind]["valid"][valid_idx]
        logits = (clf.decision_function(valid_matrix) if hasattr(clf, "decision_function")
                  else np.log(np.maximum(clf.predict_proba(valid_matrix), 1e-12)))
        return _fit_temperature(np.asarray(logits, dtype=float), y_true, list(clf.classes_))

    class_temperature = temperature_for(fitted[selected_class_name], kind_of(selected_class_name),
                                        class_idx["valid"][0], y_valid)
    cwe_temperature = temperature_for(cwe_fitted[selected_cwe_name], kind_of(selected_cwe_name),
                                      cwe_idx["valid"][0], cy_valid)

    print("[train-ml] final fit and export", flush=True)

    def final_fit(name, idx_by_split):
        kind = kind_of(name)
        train_matrix = sparse_vstack([
            mats[kind]["train"][idx_by_split["train"][0]],
            mats[kind]["valid"][idx_by_split["valid"][0]],
        ])
        y_all = idx_by_split["train"][1] + idx_by_split["valid"][1]
        clf = make_clf(name).fit(train_matrix, y_all)
        return Pipeline([("tf", vecs[kind]), ("clf", clf)]), clf, kind

    final_class_pipe, final_class, class_kind = final_fit(selected_class_name, class_idx)
    final_cwe_pipe, final_cwe, cwe_kind = final_fit(selected_cwe_name, cwe_idx)
    class_test_matrix = mats[class_kind]["test"][x_test_idx]
    cwe_test_matrix = mats[cwe_kind]["test"][cx_test_idx]
    def full_probabilities(clf, matrix, temperature):
        if hasattr(clf, "predict_proba"):
            return clf.predict_proba(matrix)
        logits = np.asarray(clf.decision_function(matrix), dtype=float) / temperature
        logits = logits - logits.max(axis=1, keepdims=True)
        exp = np.exp(logits)
        return exp / exp.sum(axis=1, keepdims=True)

    report["models"]["class_test_full_sklearn"] = _metrics(
        y_test, final_class.predict(class_test_matrix),
        full_probabilities(final_class, class_test_matrix, class_temperature), list(final_class.classes_))
    report["models"]["cwe_test_full_sklearn"] = _metrics(
        cy_test, final_cwe.predict(cwe_test_matrix),
        full_probabilities(final_cwe, cwe_test_matrix, cwe_temperature), list(final_cwe.classes_))
    fp_artifact, fp_metrics = _train_fp_model()
    report["false_positive_lab_model"] = fp_metrics
    artifact = {
        "schema_version": 1,
        "model_version": "offseccyber-tfidf-classical-v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "id": DATASET_ID, "revision": DATASET_REVISION,
            "license_distribution": "Apache-2.0; underlying sources mixed",
            "text_mode": mode,
            "train_records": len(y_train) + len(y_valid),
            "cwe_train_records": len(cy_train) + len(cy_valid),
        },
        "class_model": _export_linear(final_class_pipe, top_per_label=600, temperature=class_temperature),
        "cwe_model": _export_linear(final_cwe_pipe, top_per_label=400, temperature=cwe_temperature),
        "false_positive_model": fp_artifact,
        "safety": {
            "advisory_only": True,
            "can_confirm_or_discard": False,
            "can_change_authoritative_fields": False,
            "priority_adjustment_bounds": [-5, 5],
            "confirmed_findings_never_demoted": True,
        },
    }
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(artifact, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
    exported = MLTriage.from_path(output)
    class_predictions = [exported.class_model.predict_proba(text) for text in x_test]
    cwe_predictions = [exported.cwe_model.predict_proba(text) for text in cx_test]

    def exported_metrics(predictions, truth, model):
        artifact_labels = list(model.labels)
        probabilities, predicted = [], []
        for ranked in predictions:
            by_label = dict(ranked)
            probabilities.append([by_label.get(label, 0.0) for label in artifact_labels])
            predicted.append(ranked[0][0])
        return _metrics(truth, predicted, probabilities, artifact_labels)

    report["models"]["class_test_exported_json"] = exported_metrics(class_predictions, y_test, exported.class_model)
    report["models"]["cwe_test_exported_json"] = exported_metrics(cwe_predictions, cy_test, exported.cwe_model)
    report["artifact"] = {
        "path": str(output), "bytes": output.stat().st_size,
        "sha256": sha256_file(output), "format": "bounded JSON; no pickle",
        "class_features": len(artifact["class_model"]["features"]),
        "cwe_features": len(artifact["cwe_model"]["features"]),
        "class_temperature": class_temperature,
        "cwe_temperature": cwe_temperature,
    }
    report["duration_seconds"] = round(time.time() - started, 3)
    checkpoint()
    return report


def evaluate_artifact(data_dir: str | Path, model_path: str | Path, *, mode: str = "both") -> dict[str, Any]:
    rows = load_rows(data_dir)
    triage = MLTriage.from_path(model_path)
    result = {"model_version": triage.model_version, "artifact_sha256": triage.artifact_sha256}
    for split in ("valid", "test"):
        x, y = _dataset(rows[split], "class", mode)
        ranked = [triage.class_model.predict_proba(text) for text in x]
        labels = list(triage.class_model.labels)
        probabilities = [[dict(item).get(label, 0.0) for label in labels] for item in ranked]
        result[f"class_{split}"] = _metrics(y, [item[0][0] for item in ranked], probabilities, labels)
    return result
