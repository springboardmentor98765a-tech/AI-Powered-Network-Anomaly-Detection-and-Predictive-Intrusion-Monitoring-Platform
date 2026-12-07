"""
NetShield AI - Module 4
Memory-efficient CIC-IDS2017 sampling

Creates small samples from existing binary train/test files.
The original dataset remains unchanged.
"""

from pathlib import Path
import pandas as pd

SOURCE = Path(
    r"D:\Infosys Project\NetShield-AI-Module1"
    r"\datasets\CIC-IDS2017\processed\splits"
)

OUTPUT = SOURCE.parent / "module4_samples"

CHUNK_SIZE = 10_000
SAMPLE_FRACTION = 0.02
RANDOM_STATE = 42

OUTPUT.mkdir(parents=True, exist_ok=True)


def create_sample(input_file: Path, output_file: Path):
    print(f"\nProcessing: {input_file.name}")

    sampled_chunks = []
    total_rows = 0
    sampled_rows = 0

    for chunk in pd.read_csv(
        input_file,
        chunksize=CHUNK_SIZE,
        low_memory=True
    ):
        total_rows += len(chunk)

        sample = chunk.sample(
            frac=SAMPLE_FRACTION,
            random_state=RANDOM_STATE
        )

        sampled_rows += len(sample)
        sampled_chunks.append(sample)

        del chunk

        if total_rows % 500_000 < CHUNK_SIZE:
            print(f"Processed {total_rows:,} rows")

    result = pd.concat(
        sampled_chunks,
        ignore_index=True
    )

    result = result.sample(
        frac=1,
        random_state=RANDOM_STATE
    ).reset_index(drop=True)

    result.to_csv(output_file, index=False)

    print(f"Original rows: {total_rows:,}")
    print(f"Sample rows: {len(result):,}")
    print(f"Saved: {output_file}")

    print("\nClass distribution:")
    print(
        result["target"]
        .value_counts(normalize=True)
        .mul(100)
        .round(2)
    )

    del result
    del sampled_chunks


def main():
    create_sample(
        SOURCE / "binary_train.csv",
        OUTPUT / "module4_train_sample.csv"
    )

    create_sample(
        SOURCE / "binary_test.csv",
        OUTPUT / "module4_test_sample.csv"
    )

    print("\nSampling completed successfully.")


if __name__ == "__main__":
    main()