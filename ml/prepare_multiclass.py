
import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.model_selection import train_test_split

# Project paths
DATA_DIR = Path(
    "datasets/CIC-IDS2017/MachineLearningCVE"
)
OUTPUT_DIR = Path("ml/processed")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

RANDOM_STATE = 42
MAX_PER_LABEL_PER_FILE = 20000
MAX_PER_CATEGORY = 40000

def clean_label(value):
    return str(value).strip().upper()

def categorize(label):
    label = clean_label(label)

    if label == "BENIGN":
        return "BENIGN"

    if "DDOS" in label:
        return "DDoS"

    if "PORTSCAN" in label:
        return "PortScan"

    if "FTP-PATATOR" in label or "SSH-PATATOR" in label:
        return "Brute Force"

    if label.startswith("DOS "):
        return "DoS"

    if label == "BOT":
        return "Bot"

    if label.startswith("WEB ATTACK"):
        return "Web Attack"

    if label in ("INFILTRATION", "HEARTBLEED"):
        return "Rare Attack"

    return "Other Attack"

csv_files = sorted(DATA_DIR.glob("*.csv"))

if not csv_files:
    raise FileNotFoundError(
        f"No CSV files found in: {DATA_DIR.resolve()}"
    )

sampled_frames = []

print(f"Found {len(csv_files)} CSV files.")

for file_path in csv_files:
    print(f"\nReading: {file_path.name}")

    df = pd.read_csv(
        file_path,
        low_memory=False,
        encoding="latin1"
    )

    # Find the label column even if it has leading spaces
    label_column = next(
        (
            column for column in df.columns
            if str(column).strip().lower() == "label"
        ),
        None
    )

    if label_column is None:
        print("Skipping: Label column not found.")
        continue

    df["original_label"] = df[label_column].apply(clean_label)
    df["attack_category"] = df["original_label"].apply(categorize)
    df["source_file"] = file_path.name

    # Sample each original label within this file
    for label, group in df.groupby("original_label"):
        if len(group) > MAX_PER_LABEL_PER_FILE:
            group = group.sample(
                n=MAX_PER_LABEL_PER_FILE,
                random_state=RANDOM_STATE
            )

        sampled_frames.append(group)

    print(f"Sampled rows from file: {len(df):,}")

if not sampled_frames:
    raise ValueError("No data was collected.")

data = pd.concat(sampled_frames, ignore_index=True)

# Remove duplicate rows, if any
data = data.drop_duplicates()

print("\nCategory counts before category cap:")
print(data["attack_category"].value_counts().to_string())

# Cap large categories to keep training manageable
balanced_frames = []

for category, group in data.groupby("attack_category"):
    if len(group) > MAX_PER_CATEGORY:
        group = group.sample(
            n=MAX_PER_CATEGORY,
            random_state=RANDOM_STATE
        )

    balanced_frames.append(group)

data = pd.concat(balanced_frames, ignore_index=True)

# Remove rows with missing labels
data = data.dropna(subset=["attack_category"])

# Save a complete prepared dataset
prepared_path = OUTPUT_DIR / "multiclass_dataset.csv"
data.to_csv(prepared_path, index=False)

# Stratified train/test split by attack category
train_data, test_data = train_test_split(
    data,
    test_size=0.20,
    random_state=RANDOM_STATE,
    stratify=data["attack_category"]
)

train_path = OUTPUT_DIR / "multiclass_train.csv"
test_path = OUTPUT_DIR / "multiclass_test.csv"

train_data.to_csv(train_path, index=False)
test_data.to_csv(test_path, index=False)

print("\n========== DATASET PREPARATION COMPLETE ==========")
print(f"Total prepared rows: {len(data):,}")
print(f"Training rows:       {len(train_data):,}")
print(f"Testing rows:        {len(test_data):,}")

print("\nFinal category counts:")
print(data["attack_category"].value_counts().to_string())

print("\nTraining category counts:")
print(train_data["attack_category"].value_counts().to_string())

print("\nSaved files:")
print(prepared_path)
print(train_path)
print(test_path)
