from pathlib import Path
from functools import lru_cache
from threading import RLock

_dataset_lock = RLock()

import pandas as pd


# ==========================================
# PROCESSED DATASET LOCATION
# ==========================================

DATASET_PATH = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "processed"
    / "traffic.parquet"
)


# ==========================================
# LOAD AND CACHE DATASET
# ==========================================

@lru_cache(maxsize=1)
def _load_dataset():

    if not DATASET_PATH.exists():

        raise FileNotFoundError(
            "Processed dataset not found. "
            "Run python -m app.preprocess_dataset first."
        )

    print("NetShield AI: Loading processed dataset...")

    df = pd.read_parquet(
        DATASET_PATH,
        engine="pyarrow",
        dtype_backend="pyarrow"
    )

    # Keep Arrow-backed strings compact; retain native datetime operations.
    df["Timestamp"] = pd.to_datetime(df["Timestamp"])

    print(
        f"NetShield AI: {len(df):,} records loaded."
    )

    return df


# ==========================================
# FILTER NETWORK TRAFFIC
# ==========================================

def load_dataset():
    with _dataset_lock:
        return _load_dataset()


def filter_dataset(
    protocol=None,
    label=None,
    traffic_type=None
):

    df = load_dataset()

    mask = pd.Series(
        True,
        index=df.index
    )

    if protocol:

        mask &= (
            df["Protocol"] == str(protocol).strip()
        )

    if label:

        mask &= (
            df["Label"].str.lower()
            == label.strip().lower()
        )

    if traffic_type:

        mask &= (
            df["Traffic Type"].str.lower()
            == traffic_type.strip().lower()
        )

    return df.loc[mask].copy()


# ==========================================
# CLEAR DATASET CACHE
# ==========================================

def clear_dataset_cache():

    with _dataset_lock:
        _load_dataset.cache_clear()

    print("NetShield AI: Dataset cache cleared.")


# ==========================================
# STANDALONE VERIFICATION
# ==========================================

if __name__ == "__main__":

    df = load_dataset()

    print("\nTotal records:", len(df))

    print("\nAvailable columns:")

    print(df.columns.tolist())

    print("\nTraffic distribution:")

    print(
        df["Traffic Type"]
        .value_counts()
        .to_string()
    )

    attacks = filter_dataset(
        traffic_type="attack"
    )

    print("\nTotal attack records:", len(attacks))

    normal = filter_dataset(
        traffic_type="normal"
    )

    print("Total normal records:", len(normal))

    print("\nDataset Store verification completed.")