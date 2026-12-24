
import csv
import random
from collections import Counter, defaultdict
from pathlib import Path

SOURCE = Path(
    r"D:\Infosys Project\NetShield-AI-Module1\datasets\CIC-IDS2017\processed\cicids2017_model_ready.csv"
)

OUTPUT = SOURCE.parent / "colab_multiclass_sample.csv"

SAMPLES_PER_CLASS = 5000
random.seed(42)

print("Step 1/3: Counting records by class...")

counts = Counter()

with SOURCE.open("r", newline="", encoding="utf-8-sig") as f:
    reader = csv.reader(f)
    header = next(reader)
    label_index = header.index("label")

    for row in reader:
        counts[row[label_index]] += 1

print("Original class counts:")
for label, count in sorted(counts.items()):
    print(f"{label}: {count}")

print("\nStep 2/3: Selecting records using reservoir sampling...")

reservoirs = defaultdict(list)
seen = Counter()

with SOURCE.open("r", newline="", encoding="utf-8-sig") as f:
    reader = csv.reader(f)
    next(reader)

    for index, row in enumerate(reader):
        label = row[label_index]
        seen[label] += 1

        bucket = reservoirs[label]

        if len(bucket) < SAMPLES_PER_CLASS:
            bucket.append(index)
        else:
            position = random.randrange(seen[label])
            if position < SAMPLES_PER_CLASS:
                bucket[position] = index

selected = set()
for indices in reservoirs.values():
    selected.update(indices)

print(f"Selected records: {len(selected)}")

print("\nStep 3/3: Writing the smaller CSV...")

written = Counter()

with SOURCE.open("r", newline="", encoding="utf-8-sig") as source:
    reader = csv.reader(source)
    output_header = next(reader)

    with OUTPUT.open("w", newline="", encoding="utf-8") as destination:
        writer = csv.writer(destination)
        writer.writerow(output_header)

        for index, row in enumerate(reader):
            if index in selected:
                writer.writerow(row)
                written[row[label_index]] += 1

print("\nSampling completed!")
print("Output:", OUTPUT)
print("Final class distribution:")

for label, count in sorted(written.items()):
    print(f"{label}: {count}")

print(f"\nTotal records: {sum(written.values())}")
