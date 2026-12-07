from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.model_selection import (
    train_test_split,
    GroupShuffleSplit
)

from .features import (
    FEATURE_COLUMNS,
    TARGET_COLUMN,
    RANDOM_STATE,
    TEST_SIZE,
    MAX_TRAINING_RECORDS
)


BACKEND_DIR = Path(__file__).resolve().parents[2]

DATASET_PATH = BACKEND_DIR / "data" / "cic.csv"


def prepare_training_data():

    print("Loading training dataset...")

    df = pd.read_csv(
        DATASET_PATH,
        usecols=FEATURE_COLUMNS + [TARGET_COLUMN],
        low_memory=False
    )

    original_count = len(df)

    print(f"Original records: {original_count:,}")

    # Clean target labels
    df[TARGET_COLUMN] = (
        df[TARGET_COLUMN]
        .astype("string")
        .str.strip()
    )

    # Convert features into numeric values
    for column in FEATURE_COLUMNS:

        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        )

    # Remove invalid numeric values
    df.replace(
        [np.inf, -np.inf],
        np.nan,
        inplace=True
    )

    df = df.dropna()

    df = df[df[TARGET_COLUMN] != ""]

    print(f"Valid records: {len(df):,}")

    # Remove exact duplicate records
    df = df.drop_duplicates().reset_index(drop=True)

    print(f"Unique records: {len(df):,}")

    # Preserve minority classes during sampling

    print("\nUnique records per class:")
    print(df[TARGET_COLUMN].value_counts())

    class_count = df[TARGET_COLUMN].nunique()

    records_per_class = MAX_TRAINING_RECORDS // class_count

    sampled_groups = []

    for label, group in df.groupby(TARGET_COLUMN):

        sample_size = min(
            len(group),
        records_per_class
        )

        sampled_group = group.sample(
            n=sample_size,
            random_state=RANDOM_STATE
        )

        sampled_groups.append(sampled_group)

    df = pd.concat(
        sampled_groups,
        ignore_index=True
    )

    df = df.sample(
        frac=1,
        random_state=RANDOM_STATE
    ).reset_index(drop=True)

    
    print(f"Selected records: {len(df):,}")

    X = df[FEATURE_COLUMNS]
    y = df[TARGET_COLUMN]

    # Keep identical feature vectors together
    # to reduce duplicate-related data leakage
    groups = pd.util.hash_pandas_object(
        X,
        index=False
    )

    splitter = GroupShuffleSplit(
        n_splits=1,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE
    )

    train_idx, test_idx = next(
        splitter.split(X, y, groups)
    )

    X_train = X.iloc[train_idx]
    X_test = X.iloc[test_idx]

    y_train = y.iloc[train_idx]
    y_test = y.iloc[test_idx]

    if set(y_train.unique()) != set(y.unique()):
        raise ValueError(
            "Training split is missing a traffic class."
        )

    if set(y_test.unique()) != set(y.unique()):
        raise ValueError(
            "Testing split is missing a traffic class."
        )

    print("\nTraining records:", len(X_train))
    print("Testing records:", len(X_test))
    print("Input features:", len(FEATURE_COLUMNS))

    print("\nTraining label distribution:")
    print(y_train.value_counts())

    print("\nTesting label distribution:")
    print(y_test.value_counts())

    return X_train, X_test, y_train, y_test


if __name__ == "__main__":

    print("=" * 60)
    print("NETSHIELD AI - ML DATA PREPARATION")
    print("=" * 60)

    prepare_training_data()

    print("\n" + "=" * 60)
    print("ML DATA PREPARATION COMPLETED")
    print("=" * 60)