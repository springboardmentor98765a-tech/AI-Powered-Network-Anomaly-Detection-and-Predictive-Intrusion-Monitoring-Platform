"""
Run this first:   python check_dataset.py data\\your_file.csv
It reads the dataset in blocks (nothing is changed) and tells you whether it can be used
for Module 4. With no argument it uses the first .csv found in the 'data' folder.
"""
import glob
import json
import sys

from app.prediction.schema_check import DatasetError, inspect_csv


def main() -> int:
    if len(sys.argv) > 1:
        path = sys.argv[1]
    else:
        found = sorted(glob.glob("data/*.csv"))
        if not found:
            print("No CSV found. Put the dataset in the 'data' folder or pass its path.")
            return 2
        path = found[0]

    print(f"Checking: {path}\n(this reads the file in blocks and may take a minute for big files)\n")
    try:
        report = inspect_csv(path)
    except DatasetError as err:
        print(f"FAILED ({err.code}): {err.message}")
        return 1

    print(f"File:             {report['file']}  ({report['size_mb']} MB, {report['columns_in_file']} columns)")
    print(f"Data rows:        {report['rows']:,}")
    print(f"Label column:     {report['label_column']!r}")
    print("Labels:")
    for name, count in report["label_counts"].items():
        print(f"   {name:<28}{count:>12,}   ({100 * count / report['rows']:.2f}%)")
    print(f"Benign / attack:  {report['benign_rows']:,} / {report['attack_rows']:,}  (attack share {report['attack_share_pct']}%)")
    print(f"Usable features:  {report['features_matched']} of {report['features_matched'] + len(report['features_missing'])}")
    if report["features_missing"]:
        print("   Not in this file:", ", ".join(report["features_missing"]))
    if report["identifier_columns_ignored"]:
        print("Ignored on purpose (identifiers):", ", ".join(report["identifier_columns_ignored"]))
    if report["unused_by_design"]:
        print("Present but not used (cannot be computed from live packet metadata):")
        for item in report["unused_by_design"]:
            print(f"   {item['name']}: {item['reason']}")
    if report["columns_with_bad_values"]:
        print("Columns with empty/infinite values:", json.dumps(report["columns_with_bad_values"]))

    for w in report["warnings"]:
        print("WARNING:", w)
    for p in report["problems"]:
        print("PROBLEM:", p)

    print("\nRESULT:", "PASSED, the dataset can be used for training." if report["passes"] else "FAILED, see the problems above.")
    return 0 if report["passes"] else 1


if __name__ == "__main__":
    sys.exit(main())