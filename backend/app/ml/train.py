# NetShield AI — Model training and evaluation
# Developed by Krish | SKK Projects
"""
Run from the backend folder:
    python -m app.ml.train --datasets ../../datasets        # folder with CICIDS2017/ and UNSW-NB15/
    python -m app.ml.train --cicids a.csv b.csv --unsw c.csv # or name the files yourself
    python -m app.ml.train                                  # synthetic data (no download needed)

It trains TWO kinds of AI:
 1. Anomaly detector  -> learns what NORMAL traffic looks like, flags anything unusual
    We train Isolation Forest AND a nearest-normal detector, compare them, and keep the winner.
 2. Classifier        -> learns each ATTACK type by example (intrusion prediction / attack classification)
    We train Random Forest AND XGBoost, compare them, and keep the winner.
"""
import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (accuracy_score, classification_report, confusion_matrix,
                             f1_score, precision_score, recall_score)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

from app.config import settings
from app.ml.features import (FEATURES, balanced_sample, clean_dataframe, load_cicids, load_unsw,
                             transform)
from app.ml.novelty import NearestNormal
from app.ml.synthetic import generate_dataset


try:
    from xgboost import XGBClassifier
    HAS_XGB = True

except Exception as exc:
    print(f"[train] XGBoost unavailable: {exc}")
    print("[train] Falling back to Random Forest.")

    XGBClassifier = None
    HAS_XGB = False


BUNDLE_PATH = settings.MODEL_DIR / "netshield_models.joblib"
METRICS_PATH = settings.MODEL_DIR / "metrics.json"
REPORT_PATH = settings.MODEL_DIR / "detection_report.md"
# Real rows the model never saw in training, kept to check the AI (app/services/validation.py)
VALIDATION_PATH = settings.MODEL_DIR / "validation_flows.csv"

CICIDS, UNSW, SENSOR_STYLE = "CICIDS2017", "UNSW-NB15", "Sensor-style"


def find_datasets(folder: str | Path | None = None) -> dict:
    """Look for real datasets: <folder>/CICIDS2017/*.csv and <folder>/UNSW-NB15/*.csv."""
    folder = Path(folder or settings.DATASET_DIR).expanduser()
    found = {}
    for key, name in (("cicids", "CICIDS2017"), ("unsw", "UNSW-NB15")):
        files = [f for f in (folder / name).glob("*.csv") if not f.name.startswith("._")]
        if files:
            found[key] = sorted(str(f) for f in files)
    return found


def load_data(cicids=None, unsw=None, rows: int = 60_000) -> tuple[pd.DataFrame, str]:
    """`rows` is the maximum per dataset. The 'dataset' column lets us score each one separately."""
    frames, sources = [], []
    if cicids:
        frames.append(load_cicids(cicids, rows).assign(dataset=CICIDS)); sources.append(CICIDS)
    if unsw:
        frames.append(load_unsw(unsw, rows).assign(dataset=UNSW)); sources.append(UNSW)
    if frames:
        # A small share of sensor-style flows teaches the model the raw tshark/Wireshark format
        # (real SYN counts), which the public CSV files do not contain. They are used for
        # training only: every headline score is measured on real, unseen dataset rows.
        frames.append(generate_dataset(max(1_000, rows // 6)).assign(dataset=SENSOR_STYLE))
    else:
        frames.append(generate_dataset(rows).assign(dataset=SENSOR_STYLE))
        sources.append("Synthetic (CICIDS-style)")
    return clean_dataframe(pd.concat(frames, ignore_index=True)), " + ".join(sources)


def fit_anomaly_detector(benign_train: np.ndarray) -> tuple[IsolationForest, float]:
    """Fit the unsupervised detector using only training-set benign flows."""
    if len(benign_train) == 0:
        raise ValueError("Training data must contain at least one BENIGN flow for anomaly detection.")
    iforest = IsolationForest(n_estimators=200, contamination="auto", random_state=42, n_jobs=-1)
    iforest.fit(benign_train)
    benign_scores = -iforest.score_samples(benign_train)
    # The highest 2.5% of scores from known-normal training traffic is anomalous.
    threshold = float(np.percentile(benign_scores, 97.5))
    return iforest, threshold


def fit_nearest_normal(benign_train: np.ndarray) -> tuple[NearestNormal, float]:
    """Distance-based detector. The alarm line comes from normal flows it has not memorised."""
    order = np.random.default_rng(42).permutation(len(benign_train))
    held_out = max(1, len(benign_train) // 5)
    model = NearestNormal().fit(benign_train[order[held_out:]])
    return model, float(np.percentile(-model.score_samples(benign_train[order[:held_out]]), 97.5))


def dataset_names(df: pd.DataFrame) -> np.ndarray:
    return (df["dataset"] if "dataset" in df else pd.Series("", index=df.index)).to_numpy(dtype=str)


def split_rows(df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    """Row numbers for training (75%) and for testing (25%, real rows only when we have real data)."""
    dataset, labels = dataset_names(df), df["label"].to_numpy(dtype=str)
    # Same mix of attack types AND datasets on both sides of the split
    groups = np.char.add(np.char.add(dataset, "|"), labels)
    if np.unique(groups, return_counts=True)[1].min() < 2:
        groups = labels
    train_index, test_index = train_test_split(np.arange(len(df)), test_size=0.25, random_state=42, stratify=groups)
    if len(set(dataset)) > 1:
        test_index = test_index[dataset[test_index] != SENSOR_STYLE]
    return train_index, test_index


def train(cicids=None, unsw=None, rows: int = 30_000) -> dict:
    df, source = load_data(cicids, unsw, rows)
    print(f"[train] {len(df):,} clean rows from {source}")
    print(df["label"].value_counts().to_string())

    # ---------- 1. Preprocessing: log-squash, then scale every feature to a similar range
    X_raw = transform(df)
    encoder = LabelEncoder().fit(df["label"])
    y = encoder.transform(df["label"])
    dataset = dataset_names(df)
    train_index, test_index = split_rows(df)
    X_train_raw, X_test_raw = X_raw[train_index], X_raw[test_index]
    y_train, y_test, d_test = y[train_index], y[test_index], dataset[test_index]
    scaler = StandardScaler().fit(X_train_raw)
    X_train, X_test = scaler.transform(X_train_raw), scaler.transform(X_test_raw)

    if "BENIGN" not in encoder.classes_:
        raise ValueError("Training data must include BENIGN-labelled flows for anomaly detection.")
    benign_id = int(encoder.transform(["BENIGN"])[0])

    # ---------- 2. Anomaly detection (unsupervised): train ONLY on normal traffic
    benign_train = X_train[y_train == benign_id]
    truth_attack = (y_test != benign_id).astype(int)
    detectors, anomaly_name = {}, None
    for name, fit in (("IsolationForest", fit_anomaly_detector), ("NearestNormal", fit_nearest_normal)):
        model, threshold = fit(benign_train)
        detectors[name] = {"model": model, "threshold": threshold,
                           "pred": (-model.score_samples(X_test) > threshold).astype(int)}
        detectors[name]["metrics"] = _binary_metrics(truth_attack, detectors[name]["pred"])
        print(f"[train] {name} -> {detectors[name]['metrics']}")
        if anomaly_name is None or detectors[name]["metrics"]["f1"] > detectors[anomaly_name]["metrics"]["f1"]:
            anomaly_name = name
    anomaly = detectors[anomaly_name]
    anomaly_pred, threshold = anomaly["pred"], anomaly["threshold"]

    # ---------- 3. Attack classification (supervised): compare two models
    candidates = {"RandomForest": RandomForestClassifier(
        n_estimators=150, max_depth=18, min_samples_leaf=2, n_jobs=-1, random_state=42,
        class_weight="balanced_subsample")}
    if HAS_XGB:
        candidates["XGBoost"] = XGBClassifier(
            n_estimators=250, max_depth=7, learning_rate=0.15, subsample=0.9, random_state=42,
            colsample_bytree=0.9, tree_method="hist", eval_metric="mlogloss", n_jobs=-1)

    results, best_name = {}, None
    for name, model in candidates.items():
        started = time.perf_counter()
        model.fit(X_train, y_train)
        seconds = time.perf_counter() - started
        results[name] = {**_class_metrics(y_test, model.predict(X_test)), "train_seconds": round(seconds, 1)}
        print(f"[train] {name} -> {results[name]}")
        if best_name is None or results[name]["f1"] > results[best_name]["f1"]:
            best_name = name

    best = candidates[best_name]
    pred = best.predict(X_test)
    labels = list(encoder.classes_)
    binary_pred = (pred != benign_id).astype(int)
    security = _binary_metrics(truth_attack, binary_pred)

    # Score each dataset on its own, so a strong result on one cannot hide a weak one
    per_dataset = {}
    for name in sorted(set(d_test)) if len(set(dataset)) > 1 else []:
        rows_in = d_test == name
        per_dataset[name] = {
            "test_rows": int(rows_in.sum()), "classifier": _class_metrics(y_test[rows_in], pred[rows_in]),
            "security": _binary_metrics(truth_attack[rows_in], binary_pred[rows_in]),
            "anomaly_detector": _binary_metrics(truth_attack[rows_in], anomaly_pred[rows_in]),
        }
        print(f"[train] {name}: {per_dataset[name]['classifier']} | {per_dataset[name]['security']}")

    metrics = {
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "data_source": source,
        "rows_used": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "best_model": best_name,
        "models": results,
        "classifier": results[best_name],
        "anomaly_detector": {
            "model": anomaly_name,
            "threshold": threshold,
            "benign_train_rows": int(len(benign_train)),
            "benign_test_rows": int(np.sum(y_test == benign_id)),
            **anomaly["metrics"],
        },
        "anomaly_models": {name: d["metrics"] for name, d in detectors.items()},
        "security": security,  # detection rate & false positive rate of the final system
        "labels": labels,
        "confusion_matrix": confusion_matrix(y_test, pred).tolist(),
        "per_class": classification_report(y_test, pred, target_names=labels,
                                           output_dict=True, zero_division=0),
        "class_counts": df["label"].value_counts().to_dict(),
        "per_dataset": per_dataset,
        "feature_importance": dict(sorted(
            zip(FEATURES, (round(float(v), 4) for v in best.feature_importances_)), key=lambda kv: -kv[1])),
    }

    joblib.dump({
        "scaler": scaler, "anomaly_model": anomaly["model"], "anomaly_threshold": threshold,
        "anomaly_name": anomaly_name,
        "classifier": best, "classifier_name": best_name, "encoder": encoder,
        "features": FEATURES, "data_source": source,
    }, BUNDLE_PATH, compress=3)
    if CICIDS in d_test:  # keep some unseen real flows for validation
        unseen = df.iloc[test_index[d_test == CICIDS]]
        balanced_sample(unseen, 3_000, benign_share=0.6)[FEATURES + ["label"]].round(6).to_csv(
            VALIDATION_PATH, index=False)
    if METRICS_PATH.exists():  # the optional TensorFlow score stays valid if the data did not change
        old = json.loads(METRICS_PATH.read_text())
        if "deep_learning" in old and (old.get("data_source"), old.get("rows_used")) == (source, len(df)):
            metrics["deep_learning"] = old["deep_learning"]
    METRICS_PATH.write_text(json.dumps(metrics, indent=2, default=float))
    REPORT_PATH.write_text(build_report(metrics))
    print(f"[train] saved models to {BUNDLE_PATH}")
    return metrics


def _class_metrics(truth: np.ndarray, pred: np.ndarray) -> dict:
    # Average only over classes that really occur in `truth`
    average = {"labels": np.unique(truth), "average": "macro", "zero_division": 0}
    return {
        "accuracy": round(float(accuracy_score(truth, pred)), 4),
        "precision": round(float(precision_score(truth, pred, **average)), 4),
        "recall": round(float(recall_score(truth, pred, **average)), 4),
        "f1": round(float(f1_score(truth, pred, **average)), 4),
    }


def _binary_metrics(truth: np.ndarray, pred: np.ndarray) -> dict:
    tn, fp, fn, tp = confusion_matrix(truth, pred, labels=[0, 1]).ravel()
    return {
        "accuracy": round(float((tp + tn) / max(tp + tn + fp + fn, 1)), 4),
        "precision": round(float(tp / max(tp + fp, 1)), 4),
        "recall": round(float(tp / max(tp + fn, 1)), 4),
        "f1": round(float(2 * tp / max(2 * tp + fp + fn, 1)), 4),
        "detection_rate": round(float(tp / max(tp + fn, 1)), 4),
        "false_positive_rate": round(float(fp / max(fp + tn, 1)), 4),
    }


def build_report(m: dict) -> str:
    lines = [
        "# NetShield AI — Anomaly Detection Report", "",
        f"- Trained at: {m['trained_at']}", f"- Data source: {m['data_source']}",
        f"- Rows used: {m['rows_used']:,} (train {m['train_rows']:,} / test {m['test_rows']:,})",
        f"- Selected classifier: **{m['best_model']}**", "",
        "## Model comparison", "", "| Model | Accuracy | Precision | Recall | F1 |", "|---|---|---|---|---|",
    ]
    for name, r in m["models"].items():
        lines.append(f"| {name} | {r['accuracy']} | {r['precision']} | {r['recall']} | {r['f1']} |")
    a, s = m["anomaly_detector"], m["security"]
    lines += [
        "", f"## Anomaly detector: {a['model']}", "",
        f"Threshold {a['threshold']:.6f}; trained on {a['benign_train_rows']:,} benign flows.",
        f"Detection rate {a['detection_rate']}, false positive rate {a['false_positive_rate']}, F1 {a['f1']}",
        "", "## Final system (attack vs normal)", "",
        f"Threat detection rate {s['detection_rate']}, false positive rate {s['false_positive_rate']}",
    ]
    if m.get("per_dataset"):
        lines += ["", "## Results per dataset (unseen test rows)", "",
                  "| Dataset | Test rows | Accuracy | Macro F1 | Detection rate | False positive rate |",
                  "|---|---|---|---|---|---|"]
        for name, r in m["per_dataset"].items():
            lines.append(f"| {name} | {r['test_rows']:,} | {r['classifier']['accuracy']} | {r['classifier']['f1']} "
                         f"| {r['security']['detection_rate']} | {r['security']['false_positive_rate']} |")
    lines += [
        "", "## Per-class results", "", "| Class | Precision | Recall | F1 | Support |", "|---|---|---|---|---|",
    ]
    for label in m["labels"]:
        r = m["per_class"][label]
        lines.append(f"| {label} | {r['precision']:.3f} | {r['recall']:.3f} | {r['f1-score']:.3f} | {int(r['support'])} |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train NetShield AI models")
    parser.add_argument("--datasets", nargs="?", const="", metavar="FOLDER",
                        help="Folder with CICIDS2017/ and UNSW-NB15/ inside (default: DATASET_DIR)")
    parser.add_argument("--cicids", nargs="+", help="CICIDS2017 CSV file(s) or folder")
    parser.add_argument("--unsw", nargs="+", help="UNSW-NB15 CSV file(s) or folder")
    parser.add_argument("--rows", type=int, default=60_000, help="Max rows to use per dataset")
    args = parser.parse_args()
    chosen = {"cicids": args.cicids, "unsw": args.unsw}
    if args.datasets is not None:
        chosen = find_datasets(args.datasets or None)
        if not chosen:
            parser.error(f"no CSV files in {args.datasets or settings.DATASET_DIR}/CICIDS2017 or /UNSW-NB15")
    train(**chosen, rows=args.rows)
