
from pathlib import Path

import pandas as pd

PROJECT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = (
    PROJECT_DIR
    / "datasets"
    / "CIC-IDS2017"
    / "MachineLearningCVE"
)
OUTPUT_DIR = PROJECT_DIR / "ml" / "processed"

SAMPLES_PER_CLASS_PER_FILE = 20000
CHUNK_SIZE = 100000
RANDOM_STATE = 42

TRAIN_FILES = [
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
]

HOLDOUT_FILES = [
    "Friday-WorkingHours-Afternoon-DDoS.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
]


def clean_column_names(columns):
    cleaned = []
    counts = {}

    for column in columns:
        name = str(column).strip().replace("\ufeff", "")
        count = counts.get(name, 0)
        counts[name] = count + 1

        if count > 0:
            name = f"{name}.{count}"

        cleaned.append(name)

    return cleaned


def sample_file(filename):
    file_path = DATA_DIR / filename

    if not file_path.exists():
        raise FileNotFoundError(f"Dataset file not found: {file_path}")

    print(f"\nReading: {filename}")

    pools = {
        0: pd.DataFrame(),
        1: pd.DataFrame(),
    }

    for chunk in pd.read_csv(
        file_path,
        chunksize=CHUNK_SIZE,
        encoding="latin1",
        low_memory=False,
        on_bad_lines="skip",
    ):
        chunk.columns = clean_column_names(chunk.columns)

        label_columns = [
            column
            for column in chunk.columns
            if column.strip().lower() == "label"
        ]

        if not label_columns:
            raise ValueError(f"Label column not found in {filename}")

        label_column = label_columns[0]

        labels = (
            chunk[label_column]
            .astype(str)
            .str.strip()
            .str.upper()
        )

        chunk["original_label"] = labels
        chunk["target"] = (labels != "BENIGN").astype(int)
        chunk["source_file"] = filename

        chunk = chunk.drop(columns=[label_column])

        # Keep only numeric model features.
        metadata = ["original_label", "target", "source_file"]
        feature_columns = [
            column
            for column in chunk.columns
            if column not in metadata
        ]

        for column in feature_columns:
            chunk[column] = pd.to_numeric(
                chunk[column],
                errors="coerce",
            )

        chunk[feature_columns] = chunk[feature_columns].replace(
            [float("inf"), float("-inf")],
            float("nan"),
        )

        chunk[feature_columns] = chunk[feature_columns].fillna(0)

        for class_value in [0, 1]:
            class_rows = chunk[chunk["target"] == class_value]

            if class_rows.empty:
                continue

            new_sample = class_rows.sample(
                n=min(
                    len(class_rows),
                    SAMPLES_PER_CLASS_PER_FILE,
                ),
                random_state=RANDOM_STATE,
            )

            combined = pd.concat(
                [pools[class_value], new_sample],
                ignore_index=True,
            )

            if len(combined) > SAMPLES_PER_CLASS_PER_FILE:
                combined = combined.sample(
                    n=SAMPLES_PER_CLASS_PER_FILE,
                    random_state=RANDOM_STATE,
                )

            pools[class_value] = combined

    result = pd.concat(
        [pools[0], pools[1]],
        ignore_index=True,
    )

    print(f"Sampled rows: {len(result):,}")
    print(f"Benign: {(result['target'] == 0).sum():,}")
    print(f"Attack: {(result['target'] == 1).sum():,}")

    return result


def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    train_parts = []
    holdout_parts = []

    print("=" * 60)
    print("NETSHIELD AI - INDEPENDENT VALIDATION DATA PREPARATION")
    print("=" * 60)

    for filename in TRAIN_FILES:
        train_parts.append(sample_file(filename))

    for filename in HOLDOUT_FILES:
        holdout_parts.append(sample_file(filename))

    train_data = pd.concat(train_parts, ignore_index=True)
    holdout_data = pd.concat(holdout_parts, ignore_index=True)

    train_output = OUTPUT_DIR / "validation_train.csv"
    holdout_output = OUTPUT_DIR / "validation_holdout.csv"

    train_data.to_csv(train_output, index=False)
    holdout_data.to_csv(holdout_output, index=False)

    print("\n" + "=" * 60)
    print("VALIDATION DATA PREPARATION COMPLETED")
    print("=" * 60)

    print(f"\nTraining rows: {len(train_data):,}")
    print(f"Training benign: {(train_data['target'] == 0).sum():,}")
    print(f"Training attacks: {(train_data['target'] == 1).sum():,}")

    print(f"\nHoldout rows: {len(holdout_data):,}")
    print(f"Holdout benign: {(holdout_data['target'] == 0).sum():,}")
    print(f"Holdout attacks: {(holdout_data['target'] == 1).sum():,}")

    print(f"\nTraining file: {train_output}")
    print(f"Holdout file: {holdout_output}")


if __name__ == "__main__":
    main()
