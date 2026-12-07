from pathlib import Path

import pandas as pd


DATASET_PATH = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "cic.csv"
)


def inspect_dataset():

    print("\n" + "=" * 60)
    print("NETSHIELD AI - DATASET INSPECTION")
    print("=" * 60)

    if not DATASET_PATH.exists():

        print("ERROR: Dataset file not found.")
        print(DATASET_PATH)

        return

    print("\nDataset location:")
    print(DATASET_PATH)

    file_size = DATASET_PATH.stat().st_size / (1024 * 1024)

    print(f"\nDataset size: {file_size:.2f} MB")

    # Load sample records for inspection

    df = pd.read_csv(
        DATASET_PATH,
        nrows=10000,
        low_memory=False,
        encoding="utf-8-sig"
    )

    df.columns = df.columns.str.strip()

    print("\nSample rows:", len(df))
    print("Total columns:", len(df.columns))

    print("\n" + "=" * 60)
    print("AVAILABLE DATASET COLUMNS")
    print("=" * 60)

    for index, column in enumerate(df.columns, start=1):

        print(f"{index}. {column}")

    print("\n" + "=" * 60)
    print("COLUMN DATA TYPES")
    print("=" * 60)

    print(df.dtypes.to_string())

    print("\n" + "=" * 60)
    print("MISSING VALUES IN SAMPLE")
    print("=" * 60)

    missing_values = df.isnull().sum()

    missing_values = missing_values[
        missing_values > 0
    ]

    if missing_values.empty:

        print("No missing values found in sample.")

    else:

        print(missing_values.to_string())

    print("\n" + "=" * 60)
    print("SAMPLE NETWORK TRAFFIC")
    print("=" * 60)

    selected_columns = [
        "Timestamp",
        "Protocol",
        "Flow Duration",
        "Label"
    ]

    available_columns = [
        column
        for column in selected_columns
        if column in df.columns
    ]

    print(
        df[available_columns]
        .head(10)
        .to_string(index=False)
    )

    print("\n" + "=" * 60)
    print("FULL DATASET LABEL DISTRIBUTION")
    print("=" * 60)

    if "Label" in df.columns:

        labels = pd.read_csv(
            DATASET_PATH,
            usecols=lambda column: column.strip() == "Label",
            encoding="utf-8-sig",
            dtype=str
        )

        labels.columns = labels.columns.str.strip()

        print("Total dataset rows:", len(labels))

        label_values = labels["Label"].str.strip()

        print(
            label_values.value_counts(
                dropna=False
            ).to_string()
        )

    else:

        print("Label column not found.")

    print("\n" + "=" * 60)
    print("DATASET INSPECTION COMPLETED")
    print("=" * 60)


if __name__ == "__main__":

    inspect_dataset()