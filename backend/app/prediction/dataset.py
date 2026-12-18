"""
Turns the raw CIC-IDS-2018 CSV into clean, leak-free train / validation / test sets.

Every cleaning step is counted and reported (also per label), so nothing disappears silently.
The order of the steps matters for honest accuracy:
  1. drop the header rows that are repeated inside the data
  2. drop rows with empty or infinite values
  3. drop rows with negative values (counters and times cannot be negative)
  4. drop exact duplicates, BEFORE splitting, so no test row is a copy of a training row
  5. split with stratification, so every set has the same share of each label
"""
import os
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from app.prediction.features import feature_names, find_label_column, match_columns, norm
from app.prediction.schema_check import CHUNK_ROWS, DatasetError

SEED = 42
TEST_SIZE = 0.20             # 20% of all rows, never used for any decision
VAL_OF_TRAIN = 0.15          # 15% of the remaining 80% = 12% of all rows, used to choose model and threshold
MIN_CLASS_ROWS = 10          # fewer rows than this cannot be split three ways
MIN_PER_CLASS_WHEN_SAMPLING = 1_000


@dataclass
class PreparedData:
    features: List[str]
    X_train: pd.DataFrame
    X_val: pd.DataFrame
    X_test: pd.DataFrame
    y_train: np.ndarray          # 0 = Benign, 1 = Attack
    y_val: np.ndarray
    y_test: np.ndarray
    label_train: pd.Series       # the original label text, for per-attack-type results
    label_val: pd.Series
    label_test: pd.Series
    report: dict


def _count_by_label(labels: pd.Series) -> Dict[str, int]:
    return {str(k): int(v) for k, v in labels.value_counts().items()}


def load_clean(path: str, max_rows: Optional[int] = None, seed: int = SEED) -> Tuple[pd.DataFrame, pd.Series, dict]:
    """Returns (X, labels, report). X holds only the model features, as float32."""
    if not os.path.isfile(path):
        raise DatasetError("file_not_found", f"File not found: {path}")

    columns = list(pd.read_csv(path, nrows=0, low_memory=False).columns)
    label_col = find_label_column(columns)
    if label_col is None:
        raise DatasetError("no_label", "No 'Label' column was found.")
    matched, missing = match_columns(columns)
    if len(matched) < 20:
        raise DatasetError("too_few_features", f"Only {len(matched)} usable features matched. Run check_dataset.py first.")

    features = [f for f in feature_names() if f in matched]
    csv_cols = [matched[f] for f in features]

    parts: List[pd.DataFrame] = []
    label_parts: List[pd.Series] = []
    header_rows = 0
    rows_read = 0
    for chunk in pd.read_csv(path, usecols=[label_col] + csv_cols, chunksize=CHUNK_ROWS, dtype=str, low_memory=False):
        labels = chunk[label_col].astype(str).str.strip()
        is_header = labels.map(norm) == "label"
        header_rows += int(is_header.sum())
        chunk, labels = chunk[~is_header], labels[~is_header]
        rows_read += len(chunk)
        numbers = chunk[csv_cols].apply(pd.to_numeric, errors="coerce")
        numbers.columns = features
        parts.append(numbers.astype("float32"))
        label_parts.append(labels)

    if not parts:
        raise DatasetError("empty", "The file has no data rows.")
    X = pd.concat(parts, ignore_index=True)
    labels = pd.concat(label_parts, ignore_index=True)
    del parts, label_parts

    # Spelling variants of one label (Benign / BENIGN) are merged under the first spelling seen.
    first_spelling: Dict[str, str] = {}
    for name in labels.unique():
        first_spelling.setdefault(name.lower(), name)
    labels = labels.map(lambda s: first_spelling[s.lower()]).astype("category")

    before = _count_by_label(labels)

    # 2. empty or infinite values
    values = X.to_numpy()
    bad = ~np.isfinite(values).all(axis=1)
    bad_removed = int(bad.sum())
    keep = ~bad

    # 3. negative values (only on rows still kept)
    negative = (values < 0).any(axis=1) & keep
    negative_removed = int(negative.sum())
    keep &= ~negative
    del values

    X, labels = X[keep].reset_index(drop=True), labels[keep].reset_index(drop=True)

    # 4. exact duplicates (same features and same label)
    dup = pd.concat([X, labels.rename("__label__").astype(str)], axis=1).duplicated(keep="first").to_numpy()
    duplicates_removed = int(dup.sum())
    X, labels = X[~dup].reset_index(drop=True), labels[~dup].reset_index(drop=True)

    # Rows with identical features but different labels cannot be told apart by ANY model.
    # We keep them (removing them would flatter the score) and report how many there are.
    ambiguous = int(X.duplicated(keep=False).sum())

    after = _count_by_label(labels)

    sampled = False
    if max_rows and len(X) > max_rows:
        sampled = True
        frac = max_rows / len(X)
        rng = np.random.default_rng(seed)
        chosen: List[np.ndarray] = []
        for name in labels.cat.categories:
            idx = np.flatnonzero((labels == name).to_numpy())
            n = min(len(idx), max(MIN_PER_CLASS_WHEN_SAMPLING, int(len(idx) * frac)))
            chosen.append(rng.choice(idx, size=n, replace=False))
        idx_all = np.sort(np.concatenate(chosen))
        X, labels = X.iloc[idx_all].reset_index(drop=True), labels.iloc[idx_all].reset_index(drop=True)

    labels = labels.astype(str)
    report = {
        "file": os.path.basename(path),
        "rows_read": rows_read,
        "header_rows_removed": header_rows,
        "empty_or_infinite_rows_removed": bad_removed,
        "negative_value_rows_removed": negative_removed,
        "duplicate_rows_removed": duplicates_removed,
        "rows_after_cleaning": int(sum(after.values())),
        "rows_used": len(X),
        "sampled_to_fit_memory": sampled,
        "ambiguous_rows_kept": ambiguous,
        "features_used": len(features),
        "features_missing_from_file": missing,
        "labels_before_cleaning": before,
        "labels_after_cleaning": after,
        "labels_used": _count_by_label(labels),
    }
    return X, labels, report


def split_data(X: pd.DataFrame, labels: pd.Series, seed: int = SEED) -> Tuple[tuple, dict]:
    """Stratified train / validation / test split. Returns ((tr, va, te) index arrays, split report)."""
    counts = labels.value_counts()
    too_small = [str(k) for k, v in counts.items() if v < MIN_CLASS_ROWS]
    if too_small:
        raise DatasetError("class_too_small", f"These labels have fewer than {MIN_CLASS_ROWS} rows after cleaning: {too_small}")

    idx = np.arange(len(X))
    train_val_idx, test_idx = train_test_split(idx, test_size=TEST_SIZE, stratify=labels, random_state=seed)
    train_idx, val_idx = train_test_split(
        train_val_idx, test_size=VAL_OF_TRAIN, stratify=labels.iloc[train_val_idx], random_state=seed
    )
    return (train_idx, val_idx, test_idx), {}


def prepare(path: str, max_rows: Optional[int] = None, seed: int = SEED, drop_features: Sequence[str] = ()) -> PreparedData:
    X, labels, report = load_clean(path, max_rows=max_rows, seed=seed)
    (tr, va, te), _ = split_data(X, labels, seed=seed)

    drop = [f for f in drop_features if f in X.columns]
    if drop:
        X = X.drop(columns=drop)

    is_attack = (labels.str.lower() != "benign").to_numpy().astype("int8")

    def part(idx):
        return X.iloc[idx].reset_index(drop=True), is_attack[idx], labels.iloc[idx].reset_index(drop=True)

    X_tr, y_tr, l_tr = part(tr)
    X_va, y_va, l_va = part(va)
    X_te, y_te, l_te = part(te)

    report["features_dropped_on_purpose"] = drop
    report["split"] = {
        name: {
            "rows": int(len(y)),
            "attack_share_pct": round(100 * float(y.mean()), 2),
            "labels": _count_by_label(l),
        }
        for name, y, l in (("train", y_tr, l_tr), ("validation", y_va, l_va), ("test", y_te, l_te))
    }
    return PreparedData(
        features=list(X.columns),
        X_train=X_tr, X_val=X_va, X_test=X_te,
        y_train=y_tr, y_val=y_va, y_test=y_te,
        label_train=l_tr, label_val=l_va, label_test=l_te,
        report=report,
    )