from functools import lru_cache

import pandas as pd

from .dataset_store import load_dataset, filter_dataset


# ==========================================
# NETWORK MONITORING SUMMARY
# ==========================================

@lru_cache(maxsize=1)
def get_monitoring_summary():

    df = load_dataset()

    total_flows = len(df)

    normal_flows = int(
        (df["Traffic Type"] == "Normal").sum()
    )

    attack_flows = int(
        (df["Traffic Type"] == "Attack").sum()
    )

    unknown_flows = int(
        (df["Traffic Type"] == "Unknown").sum()
    )

    attacks = df[
        df["Traffic Type"] == "Attack"
    ]

    attack_counts = attacks["Label"].value_counts()

    protocol_counts = df["Protocol"].value_counts()

    earliest_timestamp = df["Timestamp"].min()
    latest_timestamp = df["Timestamp"].max()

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
            for name, count in attack_counts.items()
        ],

        "protocol_distribution": [
            {
                "protocol": str(protocol),
                "count": int(count)
            }
            for protocol, count in protocol_counts.items()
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

    df = filter_dataset(
        protocol=protocol,
        label=label,
        traffic_type=traffic_type
    )

    total_records = len(df)

    start_index = (page - 1) * page_size
    end_index = start_index + page_size

    page_data = df.iloc[start_index:end_index]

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

    df = load_dataset()

    valid_data = df.loc[
        df["Timestamp"].notna(),
        ["Timestamp", "Traffic Type"]
    ].copy()

    frequency = "D" if interval == "day" else "h"

    valid_data["Time Bucket"] = (
        valid_data["Timestamp"].dt.floor(frequency)
    )

    grouped = (
        valid_data.groupby(
            ["Time Bucket", "Traffic Type"]
        )
        .size()
        .unstack(fill_value=0)
        .sort_index()
    )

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

    df = filter_dataset(
        protocol=protocol,
        label=label,
        traffic_type=traffic_type
    )

    export_data = df[[
        "Timestamp Raw",
        "Protocol",
        "Flow Duration",
        "Label",
        "Traffic Type"
    ]].copy()

    export_data = export_data.rename(
        columns={
            "Timestamp Raw": "Timestamp",
            "Flow Duration": (
                "Flow Duration (microseconds)"
            )
        }
    )

    return export_data.to_csv(
        index=False
    )