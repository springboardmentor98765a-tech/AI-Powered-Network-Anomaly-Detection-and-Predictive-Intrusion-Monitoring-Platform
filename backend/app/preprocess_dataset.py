from pathlib import Path

import pandas as pd


# ==========================================
# DATASET PATHS
# ==========================================

DATA_DIR = (
    Path(__file__).resolve().parent.parent / "data"
)

RAW_DATASET = DATA_DIR / "cic.csv"

PROCESSED_DIR = DATA_DIR / "processed"

TRAFFIC_DATASET = PROCESSED_DIR / "traffic.parquet"


# ==========================================
# DATASET PREPROCESSING
# ==========================================

def preprocess_dataset():

    print("=" * 60)
    print("NETSHIELD AI - DATASET PREPROCESSING")
    print("=" * 60)

    if not RAW_DATASET.exists():
        raise FileNotFoundError(
            f"Dataset not found: {RAW_DATASET}"
        )

    PROCESSED_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    required_columns = [
        "Timestamp",
        "Protocol",
        "Flow Duration",
        "Label"
    ]

    print("\n[1/6] Loading network traffic dataset...")

    df = pd.read_csv(
        RAW_DATASET,
        usecols=lambda column: (
            column.strip() in required_columns
        ),
        dtype=str,
        encoding="utf-8-sig",
        low_memory=False
    )

    df.columns = df.columns.str.strip()

    missing_columns = [
        column
        for column in required_columns
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    original_count = len(df)

    print(f"Original records: {original_count:,}")

    # ==========================================
    # CLEAN TEXT VALUES
    # ==========================================

    print("\n[2/6] Cleaning dataset values...")

    for column in required_columns:

        df[column] = (
            df[column]
            .fillna("")
            .str.strip()
        )

    # Remove repeated CSV header rows

    df = df[
        df["Label"].str.lower() != "label"
    ].copy()

    # Preserve original timestamp for display

    df["Timestamp Raw"] = df["Timestamp"]

    # ==========================================
    # NORMALIZE TIMESTAMPS
    # ==========================================

    print("\n[3/6] Normalizing timestamps...")

    df["Timestamp"] = pd.to_datetime(
        df["Timestamp"],
        format="%d/%m/%Y %H:%M:%S",
        errors="coerce"
    )

    invalid_timestamps = int(
        df["Timestamp"].isna().sum()
    )

    # CIC-IDS2018 traffic should belong to 2018.
    # Preserve records but exclude unexpected dates
    # from chronological analysis.

    unexpected_dates = (
        df["Timestamp"].notna()
        & df["Timestamp"].dt.year.ne(2018)
    )

    unexpected_date_count = int(
        unexpected_dates.sum()
    )

    df.loc[
        unexpected_dates,
        "Timestamp"
    ] = pd.NaT

    # ==========================================
    # NUMERIC CONVERSION
    # ==========================================

    print("\n[4/6] Converting numeric values...")

    df["Flow Duration"] = pd.to_numeric(
        df["Flow Duration"],
        errors="coerce"
    )

    df["Flow Duration"] = df[
        "Flow Duration"
    ].replace(
        [float("inf"), float("-inf")],
        float("nan")
    )

    df.loc[
        df["Flow Duration"] < 0,
        "Flow Duration"
    ] = float("nan")

    df["Protocol"] = df["Protocol"].replace(
        "",
        "Unknown"
    )

    # ==========================================
    # TRAFFIC CLASSIFICATION
    # ==========================================

    print("\n[5/6] Classifying network traffic...")

    normalized_labels = df["Label"].str.lower()

    df["Traffic Type"] = "Attack"

    df.loc[
        normalized_labels.isin(["benign", "normal"]),
        "Traffic Type"
    ] = "Normal"

    df.loc[
        normalized_labels.isin([
            "",
            "unknown",
            "nan",
            "null",
            "none"
        ]),
        "Traffic Type"
    ] = "Unknown"

    df["Label"] = df["Label"].replace(
        "",
        "Unknown"
    )

    # Assign stable IDs within this processed dataset

    df = df.reset_index(drop=True)

    df.insert(
        0,
        "Flow ID",
        df.index + 1
    )

    # ==========================================
    # SAVE PROCESSED DATASET
    # ==========================================

    print("\n[6/6] Saving optimized dataset...")

    df.to_parquet(
        TRAFFIC_DATASET,
        engine="pyarrow",
        compression="snappy",
        index=False
    )

    # ==========================================
    # PREPROCESSING SUMMARY
    # ==========================================

    raw_size = (
        RAW_DATASET.stat().st_size / (1024 * 1024)
    )

    processed_size = (
        TRAFFIC_DATASET.stat().st_size / (1024 * 1024)
    )

    print("\n" + "=" * 60)
    print("PREPROCESSING RESULTS")
    print("=" * 60)

    print(f"Original records: {original_count:,}")
    print(f"Processed records: {len(df):,}")
    print(f"Removed rows: {original_count - len(df):,}")
    print(f"Invalid timestamps: {invalid_timestamps:,}")
    print(f"Unexpected dates: {unexpected_date_count:,}")

    print("\nTraffic distribution:")

    print(
        df["Traffic Type"]
        .value_counts()
        .to_string()
    )

    print("\nLabel distribution:")

    print(
        df["Label"]
        .value_counts()
        .to_string()
    )

    print(f"\nOriginal CSV size: {raw_size:.2f} MB")
    print(f"Processed file size: {processed_size:.2f} MB")

    print("\nProcessed dataset location:")
    print(TRAFFIC_DATASET)

    print("\n" + "=" * 60)
    print("DATASET PREPROCESSING COMPLETED")
    print("=" * 60)


if __name__ == "__main__":

    preprocess_dataset()