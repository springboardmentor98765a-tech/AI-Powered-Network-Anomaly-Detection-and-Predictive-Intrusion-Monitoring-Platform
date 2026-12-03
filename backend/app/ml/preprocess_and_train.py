"""
CICIDS2017 dataset preprocessing, normalization, and ML training pipeline
for NetShield AI intrusion prediction.

Trains supervised multi-class classifiers (Random Forest & XGBoost) on normalized
CICIDS2017 network flow telemetry to predict:
  1. Threat classification & attack category
  2. Attack probability (percentage & Low/Medium/High/Critical tier)
  3. Feature-level risk drivers and target port attack hotspots
"""

from __future__ import annotations

import json
import os
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, RobustScaler
from xgboost import XGBClassifier

ROOT_DIR = Path(__file__).resolve().parents[3]
RAW_ZIP_PATH = ROOT_DIR / "data" / "raw" / "cicids2017" / "MachineLearningCSV.zip"
PROCESSED_DIR = ROOT_DIR / "data" / "processed"
ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"

SELECTED_FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "Average Packet Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "Active Mean",
    "Idle Mean",
]

LABEL_CATEGORY_MAP = {
    "BENIGN": "BENIGN",
    "DDoS": "DDoS",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "Heartbleed": "DoS",
    "PortScan": "PortScan",
    "FTP-Patator": "Brute Force",
    "SSH-Patator": "Brute Force",
    "Bot": "Botnet",
    "Infiltration": "Infiltration",
}

CLASS_CAP = {
    "BENIGN": 20000,
    "DoS": 9000,
    "DDoS": 8000,
    "PortScan": 8000,
    "Brute Force": 6000,
    "Web Attack": 3000,
    "Botnet": 3000,
    "Infiltration": 500,
}

DAY_FILE_LABELS = {
    "Monday": "Monday (Baseline Benign)",
    "Tuesday": "Tuesday (FTP/SSH Brute Force)",
    "Wednesday": "Wednesday (DoS / Heartbleed)",
    "Thursday": "Thursday (Web Attacks / Infiltration)",
    "Friday": "Friday (Botnet / PortScan / DDoS)",
}


def map_attack_category(raw_label: str) -> str:
    lbl = str(raw_label).strip()
    if lbl in LABEL_CATEGORY_MAP:
        return LABEL_CATEGORY_MAP[lbl]
    if "Web Attack" in lbl:
        return "Web Attack"
    return "Other Attack"


def extract_day_key(filename: str) -> str:
    for day in DAY_FILE_LABELS:
        if day in filename:
            return day
    return "Unknown"


def load_and_preprocess_cicids2017(zip_path: Path = RAW_ZIP_PATH) -> tuple[pd.DataFrame, dict]:
    """
    Streams all 8 CICIDS2017 CSV files from MachineLearningCSV.zip,
    normalizes headers, cleans Inf/NaN/negative durations, aggregates
    historical attack telemetry, and builds a stratified training DataFrame.
    """
    if not zip_path.exists():
        raise FileNotFoundError(f"CICIDS2017 archive not found at {zip_path}")

    rng = np.random.default_rng(42)
    collected_by_class: dict[str, list[pd.DataFrame]] = defaultdict(list)
    raw_rows_total = 0
    dropped_invalid_rows = 0
    raw_label_counts: Counter = Counter()
    category_counts_full: Counter = Counter()
    day_attack_counts: dict[str, Counter] = defaultdict(Counter)
    port_attack_counts: dict[int, Counter] = defaultdict(Counter)

    with zipfile.ZipFile(zip_path, "r") as zf:
        csv_files = [n for n in zf.namelist() if n.endswith(".csv")]
        for csv_name in csv_files:
            day_key = extract_day_key(csv_name)
            with zf.open(csv_name) as handle:
                reader = pd.read_csv(handle, chunksize=50000, low_memory=False)
                for chunk in reader:
                    raw_rows_total += len(chunk)
                    chunk.columns = chunk.columns.str.strip()
                    chunk = chunk.loc[:, ~chunk.columns.duplicated()]

                    cols_needed = SELECTED_FEATURES + ["Label"]
                    missing = [c for c in cols_needed if c not in chunk.columns]
                    if missing:
                        continue

                    sub = chunk[cols_needed].copy()
                    sub["Label"] = sub["Label"].astype(str).str.strip()

                    # Clean numeric features and handle Infinity / NaN
                    for feat in SELECTED_FEATURES:
                        sub[feat] = pd.to_numeric(sub[feat], errors="coerce")
                    before_len = len(sub)
                    sub = sub.replace([np.inf, -np.inf], np.nan).dropna()
                    # Remove corrupt negative flow durations
                    sub = sub[sub["Flow Duration"] >= 0]
                    dropped_invalid_rows += before_len - len(sub)

                    if sub.empty:
                        continue

                    sub["AttackCategory"] = sub["Label"].map(map_attack_category)

                    # Accumulate full-dataset historical statistics
                    raw_label_counts.update(sub["Label"].value_counts().to_dict())
                    cat_dict = sub["AttackCategory"].value_counts().to_dict()
                    category_counts_full.update(cat_dict)
                    day_attack_counts[day_key].update(cat_dict)

                    attacks_only = sub[sub["AttackCategory"] != "BENIGN"]
                    if not attacks_only.empty:
                        top_ports = (
                            attacks_only.groupby(["Destination Port", "AttackCategory"])
                            .size()
                            .reset_index(name="cnt")
                        )
                        for row in top_ports.itertuples(index=False):
                            port_int = int(row[0])
                            port_attack_counts[port_int][row[1]] += int(row[2])

                    # Stratified reservoir-style collection per class
                    for cat, grp in sub.groupby("AttackCategory"):
                        cap = CLASS_CAP.get(cat, 2000)
                        # Sample proportionally per chunk so all files contribute
                        take_n = min(len(grp), max(20, cap // 6))
                        if cat in ("Web Attack", "Botnet", "Infiltration", "Brute Force"):
                            take_n = len(grp)
                        sampled = grp.sample(n=take_n, random_state=int(rng.integers(0, 100000)))
                        collected_by_class[cat].append(sampled)

    # Concatenate and enforce final per-class cap
    final_frames = []
    for cat, frames in collected_by_class.items():
        cat_df = pd.concat(frames, ignore_index=True)
        cat_df = cat_df.drop_duplicates(subset=SELECTED_FEATURES)
        cap = CLASS_CAP.get(cat, 2000)
        if len(cat_df) > cap:
            cat_df = cat_df.sample(n=cap, random_state=42)
        final_frames.append(cat_df)

    dataset = pd.concat(final_frames, ignore_index=True).sample(frac=1.0, random_state=42).reset_index(drop=True)

    # Build top attack destination port hotspots
    port_totals = []
    for port, counts in port_attack_counts.items():
        total = sum(counts.values())
        dominant = counts.most_common(1)[0][0]
        port_totals.append({
            "port": port,
            "attack_count": int(total),
            "dominant_attack": dominant,
            "breakdown": dict(counts),
        })
    port_totals.sort(key=lambda x: x["attack_count"], reverse=True)

    day_summary = []
    for day_key, label in DAY_FILE_LABELS.items():
        counts = dict(day_attack_counts.get(day_key, {}))
        benign = counts.get("BENIGN", 0)
        attacks = sum(v for k, v in counts.items() if k != "BENIGN")
        day_summary.append({
            "day": day_key,
            "label": label,
            "benign_flows": int(benign),
            "attack_flows": int(attacks),
            "attack_ratio_pct": round((attacks / max(1, benign + attacks)) * 100, 2),
            "categories": {k: int(v) for k, v in counts.items() if k != "BENIGN"},
        })

    preprocessing_stats = {
        "dataset_name": "CICIDS2017 (MachineLearningCSV)",
        "raw_files_processed": len(csv_files),
        "raw_rows_scanned": int(raw_rows_total),
        "cleaned_rows_dropped": int(dropped_invalid_rows),
        "valid_rows_analyzed": int(raw_rows_total - dropped_invalid_rows),
        "stratified_training_rows": int(len(dataset)),
        "feature_count": len(SELECTED_FEATURES),
        "normalization_method": "RobustScaler (median centering & IQR scaling) + 99.9th percentile outlier clipping",
        "full_category_distribution": {k: int(v) for k, v in category_counts_full.items()},
        "training_class_distribution": {k: int(v) for k, v in dataset["AttackCategory"].value_counts().to_dict().items()},
        "raw_label_counts": {k: int(v) for k, v in raw_label_counts.items()},
        "top_attack_ports": port_totals[:12],
        "temporal_day_breakdown": day_summary,
    }
    return dataset, preprocessing_stats


def train_and_evaluate(save_outputs: bool = True) -> dict:
    """
    Runs end-to-end preprocessing, normalization, Random Forest + XGBoost training,
    evaluation, and persists model artifacts + normalized sample CSV.
    """
    print("[ML] Loading and preprocessing CICIDS2017 dataset...")
    dataset, prep_stats = load_and_preprocess_cicids2017()
    print(f"[ML] Scanned {prep_stats['raw_rows_scanned']:,} raw rows -> {len(dataset):,} stratified training flows.")

    X = dataset[SELECTED_FEATURES].astype(np.float64).copy()
    y_raw = dataset["AttackCategory"].values

    # Clip extreme heavy-tailed flow values at 99.9th percentile (learned on full sample before split or train-only)
    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_raw)
    class_names = list(label_encoder.classes_)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    # Fit clipping bounds & RobustScaler strictly on training split (no leakage)
    clip_low = X_train.quantile(0.001).to_dict()
    clip_high = X_train.quantile(0.999).to_dict()
    for col in SELECTED_FEATURES:
        X_train[col] = X_train[col].clip(clip_low[col], clip_high[col])
        X_test[col] = X_test[col].clip(clip_low[col], clip_high[col])

    scaler = RobustScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Save normalized sample CSV for inspection
    if save_outputs:
        PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
        ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
        sample_df = pd.DataFrame(X_test_scaled[:2000], columns=SELECTED_FEATURES)
        sample_df["AttackCategory"] = label_encoder.inverse_transform(y_test[:2000])
        sample_df.to_csv(PROCESSED_DIR / "cicids2017_normalized_sample.csv", index=False)

    # 1. Train Random Forest Classifier
    print("[ML] Training Random Forest Classifier...")
    rf_model = RandomForestClassifier(
        n_estimators=160,
        max_depth=24,
        min_samples_split=4,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    rf_model.fit(X_train_scaled, y_train)
    rf_pred = rf_model.predict(X_test_scaled)
    rf_proba = rf_model.predict_proba(X_test_scaled)

    # 2. Train XGBoost Classifier
    print("[ML] Training XGBoost Classifier...")
    xgb_model = XGBClassifier(
        n_estimators=160,
        max_depth=8,
        learning_rate=0.12,
        subsample=0.85,
        colsample_bytree=0.85,
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=-1,
    )
    xgb_model.fit(X_train_scaled, y_train)
    xgb_pred = xgb_model.predict(X_test_scaled)
    xgb_proba = xgb_model.predict_proba(X_test_scaled)

    # Soft-voting Ensemble (XGBoost 0.55 + Random Forest 0.45)
    ensemble_proba = 0.55 * xgb_proba + 0.45 * rf_proba
    ensemble_pred = np.argmax(ensemble_proba, axis=1)

    benign_idx = class_names.index("BENIGN")

    def compute_metrics(y_true, y_hat, model_label: str) -> dict:
        acc = accuracy_score(y_true, y_hat)
        prec_w = precision_score(y_true, y_hat, average="weighted", zero_division=0)
        rec_w = recall_score(y_true, y_hat, average="weighted", zero_division=0)
        f1_w = f1_score(y_true, y_hat, average="weighted", zero_division=0)
        f1_macro = f1_score(y_true, y_hat, average="macro", zero_division=0)

        # Binary Intrusion vs Benign metrics
        y_true_bin = (y_true != benign_idx).astype(int)
        y_hat_bin = (y_hat != benign_idx).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_true_bin, y_hat_bin, labels=[0, 1]).ravel()
        tpr = tp / max(1, tp + fn)
        fpr = fp / max(1, fp + tn)

        per_class = []
        prec_c = precision_score(y_true, y_hat, average=None, zero_division=0)
        rec_c = recall_score(y_true, y_hat, average=None, zero_division=0)
        f1_c = f1_score(y_true, y_hat, average=None, zero_division=0)
        support_c = np.bincount(y_true, minlength=len(class_names))
        for idx, cname in enumerate(class_names):
            per_class.append({
                "category": cname,
                "precision": round(float(prec_c[idx]) * 100, 2),
                "recall": round(float(rec_c[idx]) * 100, 2),
                "f1_score": round(float(f1_c[idx]) * 100, 2),
                "support": int(support_c[idx]),
            })

        return {
            "model_name": model_label,
            "accuracy_pct": round(float(acc) * 100, 2),
            "precision_pct": round(float(prec_w) * 100, 2),
            "recall_pct": round(float(rec_w) * 100, 2),
            "f1_score_pct": round(float(f1_w) * 100, 2),
            "macro_f1_pct": round(float(f1_macro) * 100, 2),
            "detection_rate_pct": round(float(tpr) * 100, 2),
            "false_positive_rate_pct": round(float(fpr) * 100, 3),
            "per_class_metrics": per_class,
        }

    rf_metrics = compute_metrics(y_test, rf_pred, "Random Forest Classifier")
    xgb_metrics = compute_metrics(y_test, xgb_pred, "XGBoost Classifier")
    ens_metrics = compute_metrics(y_test, ensemble_pred, "Hybrid Ensemble (XGBoost + Random Forest)")

    # Feature importances (average of normalized RF & XGB importances)
    rf_imp = rf_model.feature_importances_
    xgb_imp = xgb_model.feature_importances_
    combined_imp = 0.5 * (rf_imp / max(1e-9, rf_imp.sum())) + 0.5 * (xgb_imp / max(1e-9, xgb_imp.sum()))
    feature_importance = [
        {"feature": feat, "importance_pct": round(float(imp) * 100, 2)}
        for feat, imp in sorted(zip(SELECTED_FEATURES, combined_imp), key=lambda x: x[1], reverse=True)
    ]

    # Extract 1 representative real test flow sample per category for live interactive testing
    representative_flows = {}
    X_test_reset = X_test.reset_index(drop=True)
    for idx, cname in enumerate(class_names):
        matching = np.where(y_test == idx)[0]
        if len(matching) > 0:
            # pick one with high confidence from ensemble
            best_i = matching[int(np.argmax(ensemble_proba[matching, idx]))]
            row_dict = {feat: round(float(X_test_reset.iloc[best_i][feat]), 3) for feat in SELECTED_FEATURES}
            representative_flows[cname] = row_dict

    training_report = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "class_names": class_names,
        "preprocessing": prep_stats,
        "models": {
            "ensemble": ens_metrics,
            "xgboost": xgb_metrics,
            "random_forest": rf_metrics,
        },
        "feature_importance": feature_importance[:15],
        "representative_flows": representative_flows,
    }

    if save_outputs:
        bundle = {
            "scaler": scaler,
            "rf_model": rf_model,
            "xgb_model": xgb_model,
            "label_encoder": label_encoder,
            "selected_features": SELECTED_FEATURES,
            "clip_low": clip_low,
            "clip_high": clip_high,
            "training_report": training_report,
        }
        joblib.dump(bundle, ARTIFACTS_DIR / "intrusion_model_bundle.joblib", compress=3)
        with open(ARTIFACTS_DIR / "training_report.json", "w", encoding="utf-8") as f:
            json.dump(training_report, f, indent=2)
        print(
            f"[ML] Saved model bundle & report. "
            f"Ensemble Acc={ens_metrics['accuracy_pct']}%, "
            f"XGB Acc={xgb_metrics['accuracy_pct']}%, "
            f"RF Acc={rf_metrics['accuracy_pct']}%"
        )

    return training_report


if __name__ == "__main__":
    train_and_evaluate(save_outputs=True)
