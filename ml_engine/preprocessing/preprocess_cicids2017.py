"""CICIDS2017 Dataset Preprocessing Pipeline for NetShield AI.

Loads the raw CICIDS2017 CSV files in chunks, cleans column names and invalid
values (inf, -inf, NaN, duplicates), normalizes attack labels into the 10
platform categories, performs a stratified train/test split *before* scaling to
prevent data leakage, and saves processed datasets and fitted scalers.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

BASE_DIR = Path(__file__).resolve().parents[1]
DEFAULT_RAW_DIR = Path(os.getenv("CICIDS2017_DIR", r"C:\Users\home\Downloads\ML_proj"))
PROCESSED_DIR = BASE_DIR / "data" / "processed"
MODELS_DIR = BASE_DIR / "models"

# 28 core flow features extractable both from CICIDS2017 and live TShark flows
LIVE_COMPATIBLE_FEATURES: List[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
]

CANONICAL_CATEGORIES = [
    "BENIGN",
    "DoS",
    "DDoS",
    "PortScan",
    "FTP-Patator",
    "SSH-Patator",
    "Web Attack",
    "Bot",
    "Infiltration",
    "Heartbleed",
]


def normalize_label(raw_label: str) -> str:
    """Map raw CICIDS2017 labels (including encoding variants) to canonical categories."""
    if not isinstance(raw_label, str):
        return "UNKNOWN"
    val = raw_label.strip()
    upper = val.upper()
    if upper == "BENIGN":
        return "BENIGN"
    if upper == "DDOS":
        return "DDoS"
    if upper.startswith("DOS"):
        return "DoS"
    if "PORTSCAN" in upper:
        return "PortScan"
    if "FTP-PATATOR" in upper:
        return "FTP-Patator"
    if "SSH-PATATOR" in upper:
        return "SSH-Patator"
    if "WEB ATTACK" in upper:
        return "Web Attack"
    if upper == "BOT":
        return "Bot"
    if "INFILTRATION" in upper:
        return "Infiltration"
    if "HEARTBLEED" in upper:
        return "Heartbleed"
    return val


def load_and_clean_csvs(
    raw_dir: Path,
    chunk_size: int = 100_000,
    max_benign_per_file: int | None = 45_000,
) -> Tuple[pd.DataFrame, Dict]:
    """Read all CICIDS2017 CSV files in chunks and return cleaned DataFrame + audit stats."""
    csv_files = sorted(raw_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {raw_dir}")

    stats = {
        "source_dir": str(raw_dir),
        "files_processed": [],
        "raw_rows": 0,
        "rows_after_inf_nan_drop": 0,
        "duplicates_removed": 0,
        "retained_rows": 0,
        "category_counts_raw": {},
    }

    frames: List[pd.DataFrame] = []

    for csv_path in csv_files:
        file_raw = 0
        file_kept = 0
        benign_kept_in_file = 0

        # latin1 safely handles special dash bytes in WebAttacks CSV
        for chunk in pd.read_csv(
            csv_path,
            chunksize=chunk_size,
            encoding="latin1",
            low_memory=False,
        ):
            file_raw += len(chunk)
            stats["raw_rows"] += len(chunk)

            # 1. Clean column names and remove duplicate columns (e.g., Fwd Header Length)
            chunk.columns = [str(c).strip() for c in chunk.columns]
            chunk = chunk.loc[:, ~chunk.columns.duplicated()]

            if "Label" not in chunk.columns:
                continue

            # 2. Normalize labels
            chunk["Label"] = chunk["Label"].astype(str).map(normalize_label)
            for lbl, cnt in chunk["Label"].value_counts().items():
                stats["category_counts_raw"][lbl] = (
                    stats["category_counts_raw"].get(lbl, 0) + int(cnt)
                )

            # Keep only known categories
            chunk = chunk[chunk["Label"].isin(CANONICAL_CATEGORIES)]

            # 3. Convert feature columns to numeric, replacing inf/-inf with NaN
            feature_cols = [c for c in chunk.columns if c != "Label"]
            for col in feature_cols:
                chunk[col] = pd.to_numeric(chunk[col], errors="coerce")

            chunk.replace([np.inf, -np.inf], np.nan, inplace=True)
            chunk.dropna(inplace=True)
            stats["rows_after_inf_nan_drop"] += len(chunk)

            # 4. Drop duplicates within chunk
            before_dedup = len(chunk)
            chunk.drop_duplicates(inplace=True)
            stats["duplicates_removed"] += before_dedup - len(chunk)

            if chunk.empty:
                continue

            # Optional balanced cap on BENIGN per file while keeping 100% of attacks
            if max_benign_per_file is not None:
                attacks_df = chunk[chunk["Label"] != "BENIGN"]
                benign_df = chunk[chunk["Label"] == "BENIGN"]
                remaining_budget = max(0, max_benign_per_file - benign_kept_in_file)
                if len(benign_df) > remaining_budget:
                    if remaining_budget > 0:
                        benign_df = benign_df.sample(n=remaining_budget, random_state=42)
                    else:
                        benign_df = benign_df.iloc[0:0]
                benign_kept_in_file += len(benign_df)
                chunk = pd.concat([attacks_df, benign_df], ignore_index=True)

            if not chunk.empty:
                file_kept += len(chunk)
                frames.append(chunk)

        stats["files_processed"].append(
            {"file": csv_path.name, "raw_rows": file_raw, "retained_rows": file_kept}
        )

    merged = pd.concat(frames, ignore_index=True)
    before_global_dedup = len(merged)
    merged.drop_duplicates(inplace=True)
    merged.reset_index(drop=True, inplace=True)
    stats["duplicates_removed"] += before_global_dedup - len(merged)
    stats["retained_rows"] = len(merged)
    stats["category_counts_cleaned"] = {
        str(k): int(v) for k, v in merged["Label"].value_counts().to_dict().items()
    }
    return merged, stats


def preprocess_and_save(
    raw_dir: Path = DEFAULT_RAW_DIR,
    test_size: float = 0.2,
    max_benign_per_file: int | None = 45_000,
    max_attack_per_class: int | None = 80_000,
) -> Dict:
    """Run full preprocessing workflow with strict leakage prevention."""
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)

    df, stats = load_and_clean_csvs(
        raw_dir=raw_dir,
        max_benign_per_file=max_benign_per_file,
    )

    # Cap massive attack classes (e.g. DoS Hulk) while preserving 100% of rare classes
    if max_attack_per_class is not None:
        capped_parts = []
        for label, group in df.groupby("Label"):
            if label != "BENIGN" and len(group) > max_attack_per_class:
                capped_parts.append(group.sample(n=max_attack_per_class, random_state=42))
            else:
                capped_parts.append(group)
        df = pd.concat(capped_parts, ignore_index=True)
        df = df.sample(frac=1.0, random_state=42).reset_index(drop=True)

    feature_cols = [c for c in df.columns if c != "Label"]
    live_cols = [c for c in LIVE_COMPATIBLE_FEATURES if c in feature_cols]

    X = df[feature_cols].astype(np.float32)
    y_multiclass_str = df["Label"].values
    y_binary = (df["Label"] != "BENIGN").astype(np.int64).values

    label_encoder = LabelEncoder()
    y_multiclass = label_encoder.fit_transform(y_multiclass_str)

    # Stratified split BEFORE any scaling to prevent data leakage
    indices = np.arange(len(df))
    train_idx, test_idx = train_test_split(
        indices,
        test_size=test_size,
        stratify=y_multiclass,
        random_state=42,
    )

    X_train_full = X.iloc[train_idx].to_numpy(dtype=np.float32)
    X_test_full = X.iloc[test_idx].to_numpy(dtype=np.float32)

    X_train_live = df[live_cols].iloc[train_idx].to_numpy(dtype=np.float32)
    X_test_live = df[live_cols].iloc[test_idx].to_numpy(dtype=np.float32)

    y_train_bin, y_test_bin = y_binary[train_idx], y_binary[test_idx]
    y_train_multi, y_test_multi = y_multiclass[train_idx], y_multiclass[test_idx]

    # Fit scalers ONLY on training split
    scaler_full = StandardScaler()
    X_train_full_scaled = scaler_full.fit_transform(X_train_full).astype(np.float32)
    X_test_full_scaled = scaler_full.transform(X_test_full).astype(np.float32)

    scaler_live = StandardScaler()
    X_train_live_scaled = scaler_live.fit_transform(X_train_live).astype(np.float32)
    X_test_live_scaled = scaler_live.transform(X_test_live).astype(np.float32)

    # Save processed numpy arrays for fast training
    np.savez_compressed(
        PROCESSED_DIR / "dataset_splits.npz",
        X_train_full=X_train_full_scaled,
        X_test_full=X_test_full_scaled,
        X_train_live=X_train_live_scaled,
        X_test_live=X_test_live_scaled,
        y_train_bin=y_train_bin,
        y_test_bin=y_test_bin,
        y_train_multi=y_train_multi,
        y_test_multi=y_test_multi,
    )

    # Save real held-out test records for Dataset Demonstration Mode (never seen in training)
    test_df = df.iloc[test_idx].copy()
    demo_parts = []
    for label, group in test_df.groupby("Label"):
        n_take = min(len(group), 250 if label == "BENIGN" else 150)
        demo_parts.append(group.sample(n=n_take, random_state=42))
    demo_df = pd.concat(demo_parts, ignore_index=True).sample(frac=1.0, random_state=42)
    demo_df.to_csv(PROCESSED_DIR / "demo_test_samples.csv", index=False)

    # Save preprocessors and metadata
    joblib.dump(scaler_full, MODELS_DIR / "scaler_full.joblib")
    joblib.dump(scaler_live, MODELS_DIR / "scaler_live.joblib")
    joblib.dump(label_encoder, MODELS_DIR / "label_encoder.joblib")

    # Compute benign baseline stats on training split for transparent behavioral thresholds
    benign_train_df = df.iloc[train_idx]
    benign_train_df = benign_train_df[benign_train_df["Label"] == "BENIGN"]
    baseline_stats = {}
    for col in live_cols:
        series = benign_train_df[col]
        baseline_stats[col] = {
            "mean": float(series.mean()),
            "std": float(series.std() or 1.0),
            "p95": float(series.quantile(0.95)),
            "p99": float(series.quantile(0.99)),
        }

    metadata = {
        "full_features": feature_cols,
        "live_features": live_cols,
        "classes": [str(c) for c in label_encoder.classes_],
        "train_samples": int(len(train_idx)),
        "test_samples": int(len(test_idx)),
        "demo_samples": int(len(demo_df)),
        "benign_baseline": baseline_stats,
    }
    with open(MODELS_DIR / "feature_metadata.json", "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    stats["final_modeling_rows"] = int(len(df))
    stats["train_samples"] = int(len(train_idx))
    stats["test_samples"] = int(len(test_idx))
    stats["demo_samples"] = int(len(demo_df))
    stats["category_counts_modeling"] = {
        str(k): int(v) for k, v in df["Label"].value_counts().to_dict().items()
    }
    with open(PROCESSED_DIR / "preprocessing_summary.json", "w", encoding="utf-8") as f:
        json.dump(stats, f, indent=2)

    return stats


def main():
    parser = argparse.ArgumentParser(description="Preprocess CICIDS2017 CSV files.")
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW_DIR)
    parser.add_argument("--full", action="store_true", help="Disable per-file BENIGN cap")
    args = parser.parse_args()

    max_benign = None if args.full else 45_000
    max_attack = None if args.full else 80_000
    summary = preprocess_and_save(
        raw_dir=args.raw_dir,
        max_benign_per_file=max_benign,
        max_attack_per_class=max_attack,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
