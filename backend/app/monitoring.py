from functools import lru_cache

import pandas as pd

from .dataset_store import DATASET_PATH
import json
import pyarrow.parquet as pq
from collections import Counter

def batches(protocol=None, label=None, traffic_type=None):
    for batch in pq.ParquetFile(DATASET_PATH).iter_batches(batch_size=16384, use_threads=False):
        df = batch.to_pandas()
        for col, value in [("Protocol", protocol), ("Label", label), ("Traffic Type", traffic_type)]:
            if value:
                df = df[df[col].astype(str).str.lower() == str(value).strip().lower()]
        yield df

SNAPSHOT = DATASET_PATH.with_name("monitoring_snapshot.json")

def snapshot():
    return json.loads(SNAPSHOT.read_text(encoding="utf-8")) if SNAPSHOT.exists() else None


# ==========================================
# NETWORK MONITORING SUMMARY
# ==========================================

@lru_cache(maxsize=1)
def get_monitoring_summary():

    saved = snapshot()
    if saved is not None:
        return saved["summary"]
    total_flows = normal_flows = attack_flows = unknown_flows = 0
    attack_counts, protocol_counts = Counter(), Counter()
    earliest_timestamp = latest_timestamp = pd.NaT
    for df in batches():
        total_flows += len(df)
        normal_flows += int((df["Traffic Type"] == "Normal").sum())
        attack_flows += int((df["Traffic Type"] == "Attack").sum())
        unknown_flows += int((df["Traffic Type"] == "Unknown").sum())
        attack_counts.update(df.loc[df["Traffic Type"] == "Attack", "Label"].value_counts().to_dict())
        protocol_counts.update(df["Protocol"].value_counts().to_dict())
        lo, hi = df["Timestamp"].min(), df["Timestamp"].max()
        if pd.notna(lo) and (pd.isna(earliest_timestamp) or lo < earliest_timestamp): earliest_timestamp = lo
        if pd.notna(hi) and (pd.isna(latest_timestamp) or hi > latest_timestamp): latest_timestamp = hi

    return {
        "source": "CIC-IDS2018",
        "mode": "historical",

        "total_flows": total_flows,
        "normal_flows": normal_flows,
        "attack_flows": attack_flows,
        "unknown_flows": unknown_flows,

        "attack_distribution": [
            {
                "name": str(name),
                "value": int(count)
            }
            for name, count in attack_counts.most_common()
        ],

        "protocol_distribution": [
            {
                "protocol": str(protocol),
                "count": int(count)
            }
            for protocol, count in protocol_counts.most_common()
        ],

        "dataset_start": (
            earliest_timestamp.isoformat()
            if pd.notna(earliest_timestamp)
            else None
        ),

        "dataset_end": (
            latest_timestamp.isoformat()
            if pd.notna(latest_timestamp)
            else None
        )
    }


# ==========================================
# NETWORK TRAFFIC RECORDS
# ==========================================

@lru_cache(maxsize=128)
def get_monitoring_flows(
    page=1,
    page_size=25,
    protocol=None,
    label=None,
    traffic_type=None
):

    total_records = 0
    start_index = (page - 1) * page_size
    end_index = start_index + page_size
    parts = []
    for df in batches(protocol, label, traffic_type):
        lo = max(0, start_index - total_records)
        hi = min(len(df), end_index - total_records)
        if hi > lo:
            parts.append(df.iloc[lo:hi].copy())
        total_records += len(df)
        if not any((protocol, label, traffic_type)) and total_records >= end_index:
            total_records = pq.ParquetFile(DATASET_PATH).metadata.num_rows
            break
    page_data = pd.concat(parts) if parts else pd.DataFrame()

    records = []

    for _, row in page_data.iterrows():

        records.append({

            "flow_id": int(row["Flow ID"]),

            "timestamp": str(
                row["Timestamp Raw"]
            ),

            "protocol": str(
                row["Protocol"]
            ),

            "flow_duration": (
                str(row["Flow Duration"])
                if pd.notna(row["Flow Duration"])
                else None
            ),

            "label": str(
                row["Label"]
            ),

            "traffic_type": str(
                row["Traffic Type"]
            )
        })

    return {
        "page": page,
        "page_size": page_size,
        "total_records": total_records,

        "total_pages": (
            total_records + page_size - 1
        ) // page_size,

        "records": records
    }


# ==========================================
# NETWORK TRAFFIC TIMELINE
# ==========================================

@lru_cache(maxsize=2)
def get_monitoring_timeline(interval="hour"):

    saved = snapshot()
    if saved is not None:
        return saved["timelines"][interval]
    frequency = "D" if interval == "day" else "h"
    counts = Counter()
    for df in batches():
        valid = df.loc[df["Timestamp"].notna(), ["Timestamp", "Traffic Type"]].copy()
        valid["Time Bucket"] = valid["Timestamp"].dt.floor(frequency)
        counts.update(valid.groupby(["Time Bucket", "Traffic Type"]).size().to_dict())
    grouped = pd.Series(counts, dtype="int64").unstack(fill_value=0).sort_index() if counts else pd.DataFrame()

    timeline = []

    for timestamp, row in grouped.iterrows():

        time_format = (
            "%Y-%m-%d"
            if interval == "day"
            else "%Y-%m-%d %H:00"
        )

        timeline.append({

            "time": timestamp.strftime(time_format),

            "normal": int(
                row.get("Normal", 0)
            ),

            "attack": int(
                row.get("Attack", 0)
            ),

            "unknown": int(
                row.get("Unknown", 0)
            )
        })

    return {
        "source": "CIC-IDS2018",
        "interval": interval,
        "data": timeline
    }


# ==========================================
# EXPORT NETWORK TRAFFIC
# ==========================================

def generate_monitoring_csv(
    protocol=None,
    label=None,
    traffic_type=None
):

    # Yield bounded CSV chunks instead of building a million-row string.
    columns = ["Timestamp Raw", "Protocol", "Flow Duration", "Label", "Traffic Type"]
    names = ["Timestamp", "Protocol", "Flow Duration (microseconds)", "Label", "Traffic Type"]
    yield pd.DataFrame(columns=names).to_csv(index=False)
    for df in batches(protocol, label, traffic_type):
        yield df[columns].to_csv(index=False, header=False)


def build_snapshot():
    # Run locally against the actual processed dataset before deployment.
    if SNAPSHOT.exists():
        raise RuntimeError("Remove old snapshot before regenerating")
    result = {"summary": get_monitoring_summary(), "timelines": {i: get_monitoring_timeline(i) for i in ("hour", "day")}}
    SNAPSHOT.write_text(json.dumps(result), encoding="utf-8")
    print("Snapshot saved:", SNAPSHOT, result["summary"]["total_flows"])

if __name__ == "__main__":
    build_snapshot()
