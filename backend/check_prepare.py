"""
Step 2 check:   python check_prepare.py data\\your_file.csv
Cleans the dataset, splits it, and proves that the split is honest (no overlap, same label mix).
Optional:       python check_prepare.py data\\your_file.csv 300000     (use at most 300000 rows, for low RAM)
"""
import glob
import sys

import numpy as np
import pandas as pd

from app.prediction.dataset import prepare
from app.prediction.schema_check import DatasetError


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else (sorted(glob.glob("data/*.csv")) or [None])[0]
    max_rows = int(sys.argv[2]) if len(sys.argv) > 2 else None
    if not path:
        print("No CSV found in the 'data' folder.")
        return 2

    print(f"Preparing: {path}" + (f"  (limit {max_rows:,} rows)" if max_rows else ""))
    try:
        data = prepare(path, max_rows=max_rows)
    except DatasetError as err:
        print(f"FAILED ({err.code}): {err.message}")
        return 1

    r = data.report
    print("\n--- Cleaning (every removed row is counted) ---")
    print(f"Rows read:                       {r['rows_read']:,}")
    print(f"Repeated header rows removed:    {r['header_rows_removed']:,}")
    print(f"Empty/infinite rows removed:     {r['empty_or_infinite_rows_removed']:,}")
    print(f"Negative-value rows removed:     {r['negative_value_rows_removed']:,}")
    print(f"Exact duplicates removed:        {r['duplicate_rows_removed']:,}")
    print(f"Rows after cleaning:             {r['rows_after_cleaning']:,}")
    if r["sampled_to_fit_memory"]:
        print(f"Rows used (stratified sample):   {r['rows_used']:,}")
    print(f"Ambiguous rows kept (same numbers, different label): {r['ambiguous_rows_kept']:,}")
    print("\nLabel counts, before -> after cleaning:")
    for label, n in r["labels_before_cleaning"].items():
        print(f"   {label:<26}{n:>10,} -> {r['labels_after_cleaning'].get(label, 0):>10,}")
    print(f"\nFeatures used: {r['features_used']}")

    print("\n--- Split (stratified) ---")
    for name, s in r["split"].items():
        print(f"{name:<11}{s['rows']:>10,} rows   attack share {s['attack_share_pct']}%   {s['labels']}")

    # ---------- proof that the split is honest ----------
    sets = {"train": data.X_train, "validation": data.X_val, "test": data.X_test}
    for name, frame in sets.items():
        values = frame.to_numpy()
        assert np.isfinite(values).all(), f"{name}: contains empty or infinite values"
        assert (values >= 0).all(), f"{name}: contains negative values"
        assert list(frame.columns) == data.features, f"{name}: columns differ"
    shares = [s["attack_share_pct"] for s in r["split"].values()]
    assert max(shares) - min(shares) < 1.0, "attack share differs between sets"

    def fingerprints(frame, labels):
        keyed = frame.copy()
        keyed["__label__"] = labels.to_numpy()
        return set(pd.util.hash_pandas_object(keyed, index=False))

    f_tr, f_va, f_te = (fingerprints(sets[n], getattr(data, f"label_{k}"))
                        for n, k in (("train", "train"), ("validation", "val"), ("test", "test")))
    assert not (f_tr & f_te), "LEAK: some test rows also appear in training"
    assert not (f_tr & f_va), "LEAK: some validation rows also appear in training"
    assert not (f_va & f_te), "LEAK: some test rows also appear in validation"
    print("\nChecks passed: no empty/negative values, same columns everywhere,")
    print("the three sets share no rows, and the attack share is the same in each.")
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())