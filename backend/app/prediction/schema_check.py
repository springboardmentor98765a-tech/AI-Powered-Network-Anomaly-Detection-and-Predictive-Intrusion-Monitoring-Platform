"""
Reads a CIC-IDS-2018 CSV and reports whether it is usable for training.
It never loads the whole file into memory: it reads in chunks, so a file with a million
rows is fine on an ordinary laptop. Nothing is changed in the file.
"""
import os
from typing import Dict, List

import numpy as np
import pandas as pd

from app.prediction.features import (
    find_label_column,
    identifier_columns,
    match_columns,
    norm,
    not_live_present,
)

CHUNK_ROWS = 200_000
MIN_MATCHED_FEATURES = 20     # below this the model would have too little to learn from
MIN_ROWS = 1_000
SMALL_CLASS = 500


class DatasetError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def inspect_csv(path: str) -> dict:
    if not path or not os.path.isfile(path):
        raise DatasetError("file_not_found", f"File not found: {path}")
    if not path.lower().endswith(".csv"):
        raise DatasetError("not_csv", "The dataset must be a .csv file.")

    try:
        header = pd.read_csv(path, nrows=0, low_memory=False)
    except Exception as err:
        raise DatasetError("unreadable", f"The CSV header could not be read: {err}")

    columns: List[str] = list(header.columns)
    label_col = find_label_column(columns)
    matched, missing = match_columns(columns)
    ignored_ids = identifier_columns(columns)

    problems: List[str] = []
    warnings: List[str] = []

    if label_col is None:
        raise DatasetError("no_label", "No 'Label' column was found, so the file cannot be used for supervised training.")

    used_cols = [label_col] + list(matched.values())

    rows = 0
    header_rows = 0
    label_counts: Dict[str, int] = {}
    non_numeric = 0
    inf_cells = 0
    nan_cells = 0
    bad_rows = 0
    duplicate_rows = 0
    bad_by_column: Dict[str, int] = {}

    try:
        reader = pd.read_csv(path, usecols=used_cols, chunksize=CHUNK_ROWS, low_memory=False, dtype=str)
    except Exception as err:
        raise DatasetError("unreadable", f"The CSV could not be read: {err}")

    for chunk in reader:
        labels = chunk[label_col].astype(str).str.strip()
        is_header_row = labels.map(norm) == "label"          # the header repeated inside the data
        header_rows += int(is_header_row.sum())
        chunk = chunk[~is_header_row]
        labels = labels[~is_header_row]
        rows += len(chunk)

        for name, count in labels.value_counts().items():
            label_counts[name] = label_counts.get(name, 0) + int(count)

        numbers = chunk[list(matched.values())].apply(pd.to_numeric, errors="coerce")
        raw_missing = chunk[list(matched.values())].isna()
        coerced_bad = numbers.isna() & ~raw_missing                # text where a number should be
        non_numeric += int(coerced_bad.to_numpy().sum())
        arr = numbers.to_numpy(dtype="float64", na_value=np.nan)
        inf_mask = np.isinf(arr)
        nan_mask = np.isnan(arr)
        inf_cells += int(inf_mask.sum())
        nan_cells += int(nan_mask.sum())
        bad = inf_mask | nan_mask
        bad_rows += int(bad.any(axis=1).sum())
        for idx, name in enumerate(matched.keys()):
            count = int(bad[:, idx].sum())
            if count:
                bad_by_column[name] = bad_by_column.get(name, 0) + count
        duplicate_rows += int(chunk.duplicated().sum())

    benign_key = next((k for k in label_counts if k.lower() == "benign"), None)
    attack_counts = {k: v for k, v in label_counts.items() if k != benign_key}

    if rows < MIN_ROWS:
        problems.append(f"Only {rows} data rows were found; at least {MIN_ROWS} are needed.")
    if len(matched) < MIN_MATCHED_FEATURES:
        problems.append(f"Only {len(matched)} usable features matched; at least {MIN_MATCHED_FEATURES} are needed.")
    if benign_key is None:
        problems.append("No 'Benign' label was found. The model needs normal traffic to learn what is normal.")
    if not attack_counts:
        problems.append("No attack labels were found. The model needs attack examples to learn from.")

    for name, count in attack_counts.items():
        if count < SMALL_CLASS:
            warnings.append(f"Attack class '{name}' has only {count} rows; results for it will be unreliable.")
    if header_rows:
        warnings.append(f"{header_rows} repeated header rows are inside the data; they will be removed.")
    if bad_rows:
        warnings.append(
            f"{bad_rows} rows contain empty or infinite values ({inf_cells} infinite, {nan_cells} empty cells); "
            "they will be removed before training."
        )
    if non_numeric:
        warnings.append(f"{non_numeric} cells hold text where a number is expected; they will be treated as empty.")
    if duplicate_rows:
        warnings.append(
            f"About {duplicate_rows} duplicate rows were found (counted within each block of {CHUNK_ROWS:,} rows). "
            "Duplicates are removed before the train/test split so the test set cannot contain copies of training rows."
        )

    total_benign = label_counts.get(benign_key, 0) if benign_key else 0
    total_attack = sum(attack_counts.values())

    return {
        "file": os.path.basename(path),
        "size_mb": round(os.path.getsize(path) / (1024 * 1024), 1),
        "columns_in_file": len(columns),
        "rows": rows,
        "label_column": label_col,
        "label_counts": dict(sorted(label_counts.items(), key=lambda kv: -kv[1])),
        "benign_rows": total_benign,
        "attack_rows": total_attack,
        "attack_share_pct": round(100 * total_attack / rows, 2) if rows else 0.0,
        "features_matched": len(matched),
        "features_missing": missing,
        "matched_columns": matched,
        "identifier_columns_ignored": ignored_ids,
        "unused_by_design": not_live_present(columns),
        "rows_with_bad_values": bad_rows,
        "columns_with_bad_values": dict(sorted(bad_by_column.items(), key=lambda kv: -kv[1])[:8]),
        "warnings": warnings,
        "problems": problems,
        "passes": not problems,
    }