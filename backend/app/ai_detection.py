import csv
import logging
import math
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from threading import Lock
from time import perf_counter
from typing import Literal

import numpy as np
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict
from scipy.sparse import csr_matrix, hstack
from sklearn.cluster import MiniBatchKMeans
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    adjusted_rand_score,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    precision_score,
    recall_score,
    roc_auc_score,
    silhouette_score,
)
from sklearn.model_selection import train_test_split
from sklearn.neighbors import KNeighborsClassifier
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from .models import User
from .permissions import ADMIN, ANALYST, LEAD
from .security import get_current_user

router = APIRouter()
LOGGER = logging.getLogger(__name__)
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = PROJECT_ROOT / "UNSW-NB15"
TRAINING_PATH = DATASET_DIR / "UNSW_NB15_training-set.csv"
TESTING_PATH = DATASET_DIR / "UNSW_NB15_testing-set.csv"
SAMPLE_EVALUATION_LIMIT = 20_000
KNN_TRAIN_LIMIT = 5_000
KMEANS_TRAIN_LIMIT = 20_000
KMEANS_EVALUATION_LIMIT = 5_000
SAMPLE_PREDICTION_COUNT = 25
_DATASET_LOCK = Lock()
_METADATA_LOCK = Lock()
_MODEL_LOCK = Lock()

TargetName = Literal["binary", "attack_category"]
_TRAINED_RESULTS: dict[TargetName, dict] = {}


class TrainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: TargetName = "binary"
    force: bool = False


@dataclass
class _DatasetSplit:
    filename: str
    numeric_columns: tuple[str, ...]
    categorical_columns: tuple[str, ...]
    numeric: np.ndarray
    categorical: np.ndarray
    binary_labels: np.ndarray
    attack_categories: np.ndarray
    binary_counts: Counter[int]
    category_counts: Counter[str]

    @property
    def rows(self) -> int:
        return int(self.binary_labels.shape[0])


@dataclass
class _SplitMetadata:
    filename: str
    rows: int
    binary_counts: Counter[int]
    category_counts: Counter[str]


@dataclass
class _DatasetBundle:
    training: _DatasetSplit
    testing: _DatasetSplit
    numeric_columns: tuple[str, ...]
    categorical_columns: tuple[str, ...]
    training_filename: str
    testing_filename: str
    split_note: str


@dataclass
class _DatasetMetadata:
    training: _SplitMetadata
    testing: _SplitMetadata
    numeric_columns: tuple[str, ...]
    categorical_columns: tuple[str, ...]
    training_filename: str
    testing_filename: str
    split_note: str


@dataclass
class _PreparedFeatures:
    training: object
    testing: object


def _require_ai_detection_access(user: User = Depends(get_current_user)) -> User:
    roles = {role.role_name for role in user.roles}
    if not roles & {ADMIN, LEAD, ANALYST}:
        raise HTTPException(status_code=403, detail="AI Detection Module access required")
    return user


def _numeric_value(value: str | None, filename: str, line_number: int, column: str) -> float:
    cleaned = (value or "").strip()
    if not cleaned or cleaned.casefold() in {"nan", "none", "null"}:
        return 0.0
    try:
        parsed = float(cleaned)
    except ValueError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Invalid numeric value in {filename}, line {line_number}, column {column}",
        ) from exc
    return parsed if math.isfinite(parsed) else 0.0


def _read_split(path: Path) -> tuple[_DatasetSplit, tuple[str, ...]]:
    if not path.is_file():
        raise HTTPException(
            status_code=503,
            detail=f"UNSW-NB15 dataset split not found: {path}",
        )

    numeric_rows: list[list[float]] = []
    categorical_rows: list[list[str]] = []
    binary_labels: list[int] = []
    attack_categories: list[str] = []

    try:
        with path.open(newline="", encoding="utf-8-sig", errors="replace") as source:
            reader = csv.DictReader(source)
            raw_headers = reader.fieldnames or []
            header_map = {str(header).strip(): header for header in raw_headers}
            headers = tuple(header_map)
            required = {"proto", "service", "state", "attack_cat", "label"}
            missing = sorted(required - set(headers))
            if missing:
                raise HTTPException(
                    status_code=503,
                    detail=f"{path.name} is missing required UNSW-NB15 columns: {', '.join(missing)}",
                )

            categorical_columns = tuple(
                name for name in ("proto", "service", "state") if name in header_map
            )
            excluded = {"id", "attack_cat", "label"}
            feature_columns = tuple(name for name in headers if name not in excluded)
            numeric_columns = tuple(
                name for name in feature_columns if name not in categorical_columns
            )
            if not numeric_columns:
                raise HTTPException(
                    status_code=503,
                    detail=f"{path.name} does not contain numeric network-flow features",
                )

            for line_number, raw_row in enumerate(reader, start=2):
                row = {
                    str(key).strip(): value
                    for key, value in raw_row.items()
                    if key is not None
                }
                raw_label = (row.get("label") or "").strip()
                try:
                    label = int(float(raw_label))
                except ValueError as exc:
                    raise HTTPException(
                        status_code=503,
                        detail=f"Invalid binary label in {path.name}, line {line_number}",
                    ) from exc
                if label not in {0, 1}:
                    raise HTTPException(
                        status_code=503,
                        detail=f"Unexpected binary label in {path.name}, line {line_number}",
                    )

                raw_category = (row.get("attack_cat") or "").strip()
                category = raw_category or ("Normal" if label == 0 else "Unknown")
                numeric_rows.append([
                    _numeric_value(row.get(column), path.name, line_number, column)
                    for column in numeric_columns
                ])
                categorical_rows.append([
                    (row.get(column) or "").strip() or "unknown"
                    for column in categorical_columns
                ])
                binary_labels.append(label)
                attack_categories.append(category)
    except (OSError, csv.Error) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Could not read UNSW-NB15 split {path}: {exc}",
        ) from exc

    if not binary_labels:
        raise HTTPException(status_code=503, detail=f"UNSW-NB15 split is empty: {path.name}")

    binary_array = np.asarray(binary_labels, dtype=np.int8)
    category_array = np.asarray(attack_categories, dtype=str)
    binary_counts = Counter(int(value) for value in binary_array)
    category_counts = Counter(str(value) for value in category_array)
    split = _DatasetSplit(
        filename=path.name,
        numeric_columns=numeric_columns,
        categorical_columns=categorical_columns,
        numeric=np.asarray(numeric_rows, dtype=np.float32),
        categorical=np.asarray(categorical_rows, dtype=object),
        binary_labels=binary_array,
        attack_categories=category_array,
        binary_counts=binary_counts,
        category_counts=category_counts,
    )
    return split, headers


def _read_split_metadata(
    path: Path,
) -> tuple[_SplitMetadata, tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    if not path.is_file():
        raise HTTPException(
            status_code=503,
            detail=f"UNSW-NB15 dataset split not found: {path}",
        )

    binary_counts: Counter[int] = Counter()
    category_counts: Counter[str] = Counter()
    rows = 0
    try:
        with path.open(newline="", encoding="utf-8-sig", errors="replace") as source:
            reader = csv.reader(source)
            raw_headers = next(reader, [])
            headers = tuple(str(header).strip() for header in raw_headers)
            header_indexes = {name: index for index, name in enumerate(headers)}
            required = {"proto", "service", "state", "attack_cat", "label"}
            missing = sorted(required - set(header_indexes))
            if missing:
                raise HTTPException(
                    status_code=503,
                    detail=f"{path.name} is missing required UNSW-NB15 columns: {', '.join(missing)}",
                )

            categorical_columns = tuple(
                name for name in ("proto", "service", "state") if name in header_indexes
            )
            feature_columns = tuple(
                name for name in headers if name not in {"id", "attack_cat", "label"}
            )
            numeric_columns = tuple(
                name for name in feature_columns if name not in categorical_columns
            )
            if not numeric_columns:
                raise HTTPException(
                    status_code=503,
                    detail=f"{path.name} does not contain numeric network-flow features",
                )

            label_index = header_indexes["label"]
            category_index = header_indexes["attack_cat"]
            for line_number, row in enumerate(reader, start=2):
                if not row:
                    continue
                if max(label_index, category_index) >= len(row):
                    raise HTTPException(
                        status_code=503,
                        detail=f"Malformed row in {path.name}, line {line_number}",
                    )
                try:
                    label = int(float(row[label_index].strip()))
                except ValueError as exc:
                    raise HTTPException(
                        status_code=503,
                        detail=f"Invalid binary label in {path.name}, line {line_number}",
                    ) from exc
                if label not in {0, 1}:
                    raise HTTPException(
                        status_code=503,
                        detail=f"Unexpected binary label in {path.name}, line {line_number}",
                    )
                category = row[category_index].strip() or (
                    "Normal" if label == 0 else "Unknown"
                )
                binary_counts[label] += 1
                category_counts[category] += 1
                rows += 1
    except (OSError, csv.Error) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Could not read UNSW-NB15 split {path}: {exc}",
        ) from exc

    if not rows:
        raise HTTPException(status_code=503, detail=f"UNSW-NB15 split is empty: {path.name}")

    return (
        _SplitMetadata(
            filename=path.name,
            rows=rows,
            binary_counts=binary_counts,
            category_counts=category_counts,
        ),
        headers,
        numeric_columns,
        categorical_columns,
    )


def _is_standard_train(split: _DatasetSplit | _SplitMetadata) -> bool:
    return split.rows == 175_341 and split.binary_counts == Counter({0: 56_000, 1: 119_341})


def _is_standard_test(split: _DatasetSplit | _SplitMetadata) -> bool:
    return split.rows == 82_332 and split.binary_counts == Counter({0: 37_000, 1: 45_332})


@lru_cache(maxsize=1)
def _load_dataset_metadata_cached() -> _DatasetMetadata:
    training, training_headers, numeric_columns, categorical_columns = (
        _read_split_metadata(TRAINING_PATH)
    )
    testing, testing_headers, _, _ = _read_split_metadata(TESTING_PATH)
    if training_headers != testing_headers:
        raise HTTPException(
            status_code=503,
            detail="UNSW-NB15 training and testing files have different column layouts",
        )

    training_filename = training.filename
    testing_filename = testing.filename
    split_note = ""
    if _is_standard_test(training) and _is_standard_train(testing):
        training, testing = testing, training
        training_filename, testing_filename = testing_filename, training_filename
        split_note = (
            "The supplied filenames had the standard UNSW-NB15 train/test contents reversed. "
            "The split roles were corrected using the verified row and label counts."
        )

    return _DatasetMetadata(
        training=training,
        testing=testing,
        numeric_columns=numeric_columns,
        categorical_columns=categorical_columns,
        training_filename=training_filename,
        testing_filename=testing_filename,
        split_note=split_note,
    )


def _dataset_metadata() -> _DatasetMetadata:
    with _METADATA_LOCK:
        return _load_dataset_metadata_cached()


@lru_cache(maxsize=1)
def _load_dataset_cached() -> _DatasetBundle:
    training, training_headers = _read_split(TRAINING_PATH)
    testing, testing_headers = _read_split(TESTING_PATH)
    if training_headers != testing_headers:
        raise HTTPException(
            status_code=503,
            detail="UNSW-NB15 training and testing files have different column layouts",
        )

    training_filename = training.filename
    testing_filename = testing.filename
    split_note = ""
    if _is_standard_test(training) and _is_standard_train(testing):
        training, testing = testing, training
        training_filename, testing_filename = testing_filename, training_filename
        split_note = (
            "The supplied filenames had the standard UNSW-NB15 train/test contents reversed. "
            "The split roles were corrected using the verified row and label counts."
        )

    return _DatasetBundle(
        training=training,
        testing=testing,
        numeric_columns=training.numeric_columns,
        categorical_columns=training.categorical_columns,
        training_filename=training_filename,
        testing_filename=testing_filename,
        split_note=split_note,
    )


def _dataset() -> _DatasetBundle:
    with _DATASET_LOCK:
        return _load_dataset_cached()


def _target_values(split: _DatasetSplit, target: TargetName) -> np.ndarray:
    return split.binary_labels if target == "binary" else split.attack_categories


def _target_classes(training_labels: np.ndarray, target: TargetName) -> np.ndarray:
    if target == "binary":
        return np.asarray([0, 1], dtype=np.int8)
    return np.unique(training_labels)


def _display_label(value: object, target: TargetName) -> str:
    if target == "binary":
        return "Attack" if int(value) == 1 else "Normal"
    return str(value)


def _prepare_features(bundle: _DatasetBundle) -> _PreparedFeatures:
    scaler = StandardScaler()
    training_numeric = scaler.fit_transform(bundle.training.numeric).astype(np.float32, copy=False)
    testing_numeric = scaler.transform(bundle.testing.numeric).astype(np.float32, copy=False)
    training_parts = [csr_matrix(training_numeric)]
    testing_parts = [csr_matrix(testing_numeric)]

    if bundle.categorical_columns:
        encoder = OneHotEncoder(
            handle_unknown="ignore",
            sparse_output=True,
            dtype=np.float32,
        )
        training_categories = encoder.fit_transform(bundle.training.categorical)
        testing_categories = encoder.transform(bundle.testing.categorical)
        training_parts.append(training_categories)
        testing_parts.append(testing_categories)

    return _PreparedFeatures(
        training=hstack(training_parts, format="csr", dtype=np.float32),
        testing=hstack(testing_parts, format="csr", dtype=np.float32),
    )


def _stratified_indices(labels: np.ndarray, limit: int, seed: int = 42) -> np.ndarray:
    if labels.shape[0] <= limit:
        return np.arange(labels.shape[0])
    counts = Counter(labels.tolist())
    stratify = labels if counts and min(counts.values()) >= 2 else None
    selected, _ = train_test_split(
        np.arange(labels.shape[0]),
        train_size=limit,
        random_state=seed,
        stratify=stratify,
    )
    return np.sort(selected)


def _classification_metrics(
    model,
    true_labels: np.ndarray,
    predicted_labels: np.ndarray,
    probabilities: np.ndarray,
    classes: np.ndarray,
    target: TargetName,
) -> dict:
    labels = classes.tolist()
    precision, recall, f1, support = precision_recall_fscore_support(
        true_labels,
        predicted_labels,
        labels=labels,
        zero_division=0,
    )
    roc_auc = None
    try:
        if len(classes) == 2:
            positive_index = list(model.classes_).index(1)
            roc_auc = float(roc_auc_score(true_labels, probabilities[:, positive_index]))
        elif set(labels).issubset(set(model.classes_)):
            roc_auc = float(roc_auc_score(
                true_labels,
                probabilities,
                labels=model.classes_,
                multi_class="ovr",
                average="macro",
            ))
    except ValueError:
        roc_auc = None

    per_class = [
        {
            "label": _display_label(label, target),
            "precision": round(float(precision[index]), 4),
            "recall": round(float(recall[index]), 4),
            "f1": round(float(f1[index]), 4),
            "support": int(support[index]),
        }
        for index, label in enumerate(labels)
    ]
    attack_indexes = [
        index for index, label in enumerate(labels)
        if (int(label) == 1 if target == "binary" else str(label).casefold() != "normal")
    ]
    attack_recall = float(np.mean(recall[attack_indexes])) if attack_indexes else 0.0
    return {
        "accuracy": round(float(accuracy_score(true_labels, predicted_labels)), 4),
        "precision_macro": round(float(precision_score(
            true_labels, predicted_labels, labels=labels, average="macro", zero_division=0,
        )), 4),
        "recall_macro": round(float(recall_score(
            true_labels, predicted_labels, labels=labels, average="macro", zero_division=0,
        )), 4),
        "f1_macro": round(float(f1_score(
            true_labels, predicted_labels, labels=labels, average="macro", zero_division=0,
        )), 4),
        "attack_recall": round(attack_recall, 4),
        "roc_auc_ovr": round(roc_auc, 4) if roc_auc is not None else None,
        "labels": [_display_label(label, target) for label in labels],
        "confusion_matrix": confusion_matrix(
            true_labels, predicted_labels, labels=labels,
        ).tolist(),
        "per_class": per_class,
    }


def _behavior_summary(bundle: _DatasetBundle) -> dict:
    numeric_columns = bundle.numeric_columns
    categorical_columns = bundle.categorical_columns
    numeric_index = {name: index for index, name in enumerate(numeric_columns)}
    categorical_index = {name: index for index, name in enumerate(categorical_columns)}
    required_metrics = {"dur", "sbytes", "dbytes", "spkts", "dpkts"}
    missing_metrics = sorted(required_metrics - set(numeric_index))
    if missing_metrics:
        raise HTTPException(
            status_code=503,
            detail=f"UNSW-NB15 is missing behavioral fields: {', '.join(missing_metrics)}",
        )

    all_categories = np.concatenate((
        bundle.training.attack_categories,
        bundle.testing.attack_categories,
    ))
    all_numeric = np.vstack((bundle.training.numeric, bundle.testing.numeric))
    all_categorical = np.vstack((bundle.training.categorical, bundle.testing.categorical))
    total = int(all_categories.shape[0])
    category_counts = Counter(all_categories.tolist())

    def top_values(column: str, indices: np.ndarray) -> list[dict[str, object]]:
        position = categorical_index.get(column)
        if position is None:
            return []
        counts = Counter(all_categorical[indices, position].tolist())
        return [{"name": name, "count": count} for name, count in counts.most_common(5)]

    categories = []
    for name, count in category_counts.most_common():
        indices = np.flatnonzero(all_categories == name)
        mean_bytes = float(np.mean(
            all_numeric[indices, numeric_index["sbytes"]]
            + all_numeric[indices, numeric_index["dbytes"]]
        ))
        mean_packets = float(np.mean(
            all_numeric[indices, numeric_index["spkts"]]
            + all_numeric[indices, numeric_index["dpkts"]]
        ))
        categories.append({
            "name": name,
            "count": int(count),
            "share": round(count / total, 4) if total else 0.0,
            "mean_duration_seconds": round(float(np.mean(
                all_numeric[indices, numeric_index["dur"]]
            )), 6),
            "mean_bytes": round(mean_bytes, 2),
            "mean_packets": round(mean_packets, 2),
            "top_protocols": top_values("proto", indices),
            "top_services": top_values("service", indices),
        })

    protocol_counts = Counter()
    service_counts = Counter()
    if "proto" in categorical_index:
        protocol_counts.update(all_categorical[:, categorical_index["proto"]].tolist())
    if "service" in categorical_index:
        service_counts.update(all_categorical[:, categorical_index["service"]].tolist())

    return {
        "total_flows": total,
        "categories": categories,
        "protocols": [
            {"name": name, "count": count}
            for name, count in protocol_counts.most_common(10)
        ],
        "services": [
            {"name": name, "count": count}
            for name, count in service_counts.most_common(10)
        ],
    }


@lru_cache(maxsize=1)
def _behavior_summary_cached() -> dict:
    return _behavior_summary(_dataset())


def _overview(bundle: _DatasetBundle | _DatasetMetadata) -> dict:
    overall_binary = bundle.training.binary_counts + bundle.testing.binary_counts
    overall_categories = bundle.training.category_counts + bundle.testing.category_counts
    total = bundle.training.rows + bundle.testing.rows
    return {
        "dataset": "UNSW-NB15",
        "available": True,
        "training_rows": bundle.training.rows,
        "testing_rows": bundle.testing.rows,
        "total_rows": total,
        "training_file": bundle.training_filename,
        "testing_file": bundle.testing_filename,
        "split_note": bundle.split_note,
        "feature_count": len(bundle.numeric_columns) + len(bundle.categorical_columns),
        "numeric_feature_count": len(bundle.numeric_columns),
        "categorical_features": list(bundle.categorical_columns),
        "binary_class_counts": [
            {"name": _display_label(label, "binary"), "count": int(count)}
            for label, count in sorted(overall_binary.items())
        ],
        "attack_categories": [
            {"name": name, "count": int(count)}
            for name, count in overall_categories.most_common()
        ],
        "targets": [
            {"value": "binary", "label": "Normal vs attack"},
            {"value": "attack_category", "label": "Attack category"},
        ],
        "algorithms": [
            "Logistic Regression", "Decision Tree", "Random Forest",
            "Extra Trees", "K-Nearest Neighbors (KNN)", "MiniBatch K-Means",
        ],
        "evaluation_note": (
            f"Classifiers use a stratified held-out sample of up to {SAMPLE_EVALUATION_LIMIT:,} "
            "test rows. KNN and clustering use documented training/evaluation caps for runtime."
        ),
    }


@lru_cache(maxsize=2)
def _train_suite_cached(target: TargetName) -> dict:
    bundle = _dataset()
    prepared = _prepare_features(bundle)
    training_labels = _target_values(bundle.training, target)
    testing_labels = _target_values(bundle.testing, target)
    classes = _target_classes(training_labels, target)
    evaluation_indices = _stratified_indices(testing_labels, SAMPLE_EVALUATION_LIMIT)
    evaluation_features = prepared.testing[evaluation_indices]
    evaluation_labels = testing_labels[evaluation_indices]

    classifiers = [
        (
            "logistic_regression",
            "Logistic Regression",
            LogisticRegression(
                max_iter=500,
                tol=1e-3,
                class_weight="balanced",
                random_state=42,
            ),
            False,
        ),
        (
            "decision_tree",
            "Decision Tree",
            DecisionTreeClassifier(
                max_depth=18,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=42,
            ),
            False,
        ),
        (
            "random_forest",
            "Random Forest",
            RandomForestClassifier(
                n_estimators=40,
                max_depth=18,
                min_samples_leaf=2,
                class_weight="balanced_subsample",
                n_jobs=-1,
                random_state=42,
            ),
            False,
        ),
        (
            "extra_trees",
            "Extra Trees",
            ExtraTreesClassifier(
                n_estimators=40,
                max_depth=18,
                min_samples_leaf=2,
                class_weight="balanced",
                n_jobs=-1,
                random_state=42,
            ),
            False,
        ),
        (
            "knn",
            "K-Nearest Neighbors (KNN)",
            KNeighborsClassifier(
                n_neighbors=5,
                weights="distance",
                algorithm="brute",
                n_jobs=-1,
            ),
            True,
        ),
    ]

    model_results = []
    model_predictions: dict[str, np.ndarray] = {}
    for model_id, name, model, sampled_training in classifiers:
        if sampled_training:
            fit_indices = _stratified_indices(training_labels, KNN_TRAIN_LIMIT)
        else:
            fit_indices = np.arange(bundle.training.rows)

        started = perf_counter()
        model.fit(prepared.training[fit_indices], training_labels[fit_indices])
        fit_seconds = perf_counter() - started
        predicted = model.predict(evaluation_features)
        probabilities = model.predict_proba(evaluation_features)
        model_predictions[model_id] = np.asarray(predicted)
        metrics = _classification_metrics(
            model,
            evaluation_labels,
            model_predictions[model_id],
            probabilities,
            classes,
            target,
        )
        model_results.append({
            "id": model_id,
            "name": name,
            **metrics,
            "training_rows": int(len(fit_indices)),
            "evaluation_rows": int(len(evaluation_indices)),
            "training_seconds": round(fit_seconds, 2),
            "training_sampled": sampled_training,
        })

    best_model = max(
        model_results,
        key=lambda result: (
            result["f1_macro"],
            result["attack_recall"],
            result["accuracy"],
        ),
    )
    highest_accuracy = max(model_results, key=lambda result: result["accuracy"])

    cluster_training_indices = _stratified_indices(training_labels, KMEANS_TRAIN_LIMIT)
    clusterer = MiniBatchKMeans(
        n_clusters=len(classes),
        random_state=42,
        n_init=5,
        batch_size=1024,
        max_iter=100,
    )
    clusterer.fit(prepared.training[cluster_training_indices])
    cluster_evaluation_indices = _stratified_indices(
        evaluation_labels,
        KMEANS_EVALUATION_LIMIT,
        seed=17,
    )
    cluster_features = evaluation_features[cluster_evaluation_indices]
    cluster_labels = clusterer.predict(cluster_features)
    cluster_truth = evaluation_labels[cluster_evaluation_indices]
    silhouette_sample_size = min(1_000, len(cluster_labels))
    silhouette_indices = np.arange(silhouette_sample_size)
    silhouette = None
    distinct_clusters = np.unique(cluster_labels[silhouette_indices])
    if 1 < len(distinct_clusters) < silhouette_sample_size:
        silhouette = float(silhouette_score(
            cluster_features[silhouette_indices],
            cluster_labels[silhouette_indices],
            metric="euclidean",
        ))
    cluster_profiles = []
    for cluster_id in range(len(classes)):
        mask = cluster_labels == cluster_id
        if not np.any(mask):
            continue
        actual_distribution = Counter(
            _display_label(value, target) for value in cluster_truth[mask].tolist()
        )
        cluster_profiles.append({
            "cluster": int(cluster_id),
            "flows": int(np.count_nonzero(mask)),
            "actual_labels": [
                {"name": label, "count": int(count)}
                for label, count in actual_distribution.most_common()
            ],
        })

    example_offsets = np.unique(np.linspace(
        0,
        len(evaluation_indices) - 1,
        num=min(SAMPLE_PREDICTION_COUNT, len(evaluation_indices)),
        dtype=int,
    ))
    examples = []
    category_positions = {
        name: index for index, name in enumerate(bundle.categorical_columns)
    }
    numeric_positions = {name: index for index, name in enumerate(bundle.numeric_columns)}
    for offset in example_offsets:
        test_index = int(evaluation_indices[offset])
        categories = bundle.testing.categorical[test_index]
        numeric = bundle.testing.numeric[test_index]
        features = {}
        for name in ("proto", "service", "state"):
            if name in category_positions:
                features[name] = str(categories[category_positions[name]])
        for name, output_name in (
            ("dur", "duration_seconds"),
            ("sbytes", "source_bytes"),
            ("dbytes", "destination_bytes"),
            ("spkts", "source_packets"),
            ("dpkts", "destination_packets"),
        ):
            if name in numeric_positions:
                features[output_name] = round(
                    float(numeric[numeric_positions[name]]), 6,
                )
        examples.append({
            "sample_index": test_index,
            "features": features,
            "actual": _display_label(evaluation_labels[offset], target),
            "predictions": {
                model_id: _display_label(predictions[offset], target)
                for model_id, predictions in model_predictions.items()
            },
        })

    return {
        "dataset": "UNSW-NB15",
        "target": target,
        "training_rows": bundle.training.rows,
        "testing_rows": bundle.testing.rows,
        "evaluation_rows": len(evaluation_indices),
        "evaluation_sampled": len(evaluation_indices) < bundle.testing.rows,
        "split_note": bundle.split_note,
        "ranking_metric": "Macro F1 (tie-break: attack recall, then accuracy)",
        "best_model": {
            "id": best_model["id"],
            "name": best_model["name"],
            "f1_macro": best_model["f1_macro"],
            "accuracy": best_model["accuracy"],
            "attack_recall": best_model["attack_recall"],
        },
        "highest_accuracy_model": {
            "id": highest_accuracy["id"],
            "name": highest_accuracy["name"],
            "accuracy": highest_accuracy["accuracy"],
            "f1_macro": highest_accuracy["f1_macro"],
        },
        "models": model_results,
        "clustering": {
            "name": "MiniBatch K-Means",
            "clusters": len(classes),
            "training_rows": int(len(cluster_training_indices)),
            "evaluation_rows": int(len(cluster_evaluation_indices)),
            "adjusted_rand_index": round(
                float(adjusted_rand_score(cluster_truth, cluster_labels)), 4,
            ),
            "silhouette_score": round(silhouette, 4) if silhouette is not None else None,
            "profiles": cluster_profiles,
            "note": "Unsupervised clustering is evaluated separately; it is not ranked by classifier accuracy.",
        },
        "sample_predictions": examples,
    }


def _train_suite(target: TargetName, force: bool) -> dict:
    with _MODEL_LOCK:
        if force:
            _train_suite_cached.cache_clear()
            _TRAINED_RESULTS.pop(target, None)
        if target in _TRAINED_RESULTS:
            return _TRAINED_RESULTS[target]
        result = _train_suite_cached(target)
        _TRAINED_RESULTS[target] = result
        return result


def _cached_training_result(target: TargetName) -> dict:
    with _MODEL_LOCK:
        result = _TRAINED_RESULTS.get(target)
        if result is None:
            return {"available": False, "target": target}
        return {"available": True, **result}


@router.get("/api/ai-detection/overview")
def ai_detection_overview(
    _user: User = Depends(_require_ai_detection_access),
) -> dict:
    return _overview(_dataset_metadata())


@router.get("/api/ai-detection/behavior")
def ai_detection_behavior(
    _user: User = Depends(_require_ai_detection_access),
) -> dict:
    return _behavior_summary_cached()


@router.get("/api/ai-detection/results")
def ai_detection_results(
    target: TargetName = Query(default="binary"),
    _user: User = Depends(_require_ai_detection_access),
) -> dict:
    return _cached_training_result(target)


@router.post("/api/ai-detection/train")
def train_ai_detection_models(
    payload: TrainRequest,
    _user: User = Depends(_require_ai_detection_access),
) -> dict:
    LOGGER.info("Starting UNSW-NB15 model evaluation for target %s", payload.target)
    result = _train_suite(payload.target, payload.force)
    LOGGER.info(
        "Completed UNSW-NB15 model evaluation for target %s; best model is %s",
        payload.target,
        result["best_model"]["name"],
    )
    return result
