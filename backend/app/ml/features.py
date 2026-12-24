# NetShield AI — Feature list, dataset loaders and preprocessing
# Developed by Krish | SKK Projects
"""
A 'feature' is one measurable fact about a network flow (like duration or packet count).
Both CICIDS2017 and UNSW-NB15 use different column names, so we translate them
into ONE common format that the rest of the project understands.
"""
from pathlib import Path

import numpy as np
import pandas as pd

FEATURES = [
    "duration", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
    "flow_bytes_per_s", "flow_packets_per_s", "syn_count", "ack_count",
    "rst_count", "fin_count", "avg_packet_size", "dst_port", "protocol_num",
]

# Very large numbers (bytes per second etc.) are squashed with log so the model
# is not confused by huge values.
LOG_FEATURES = [
    "duration", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
    "flow_bytes_per_s", "flow_packets_per_s", "syn_count", "ack_count",
]

ATTACK_CLASSES = ["BENIGN", "DDoS", "PortScan", "BruteForce", "WebAttack", "Botnet"]
PROTOCOL_NUM = {"TCP": 6, "UDP": 17, "ICMP": 1}
PROTOCOL_NAME = {v: k for k, v in PROTOCOL_NUM.items()}


# ---------------------------------------------------------------- CICIDS2017
CICIDS_COLUMNS = {
    "Flow Duration": "duration",
    "Total Fwd Packets": "fwd_packets",
    "Total Backward Packets": "bwd_packets",
    "Total Length of Fwd Packets": "fwd_bytes",
    "Total Length of Bwd Packets": "bwd_bytes",
    "Flow Bytes/s": "flow_bytes_per_s",
    "Flow Packets/s": "flow_packets_per_s",
    "SYN Flag Count": "syn_count",
    "ACK Flag Count": "ack_count",
    "RST Flag Count": "rst_count",
    "FIN Flag Count": "fin_count",
    "Average Packet Size": "avg_packet_size",
    "Destination Port": "dst_port",
    "Label": "label",
}


def map_cicids_label(label: str) -> str | None:
    label = str(label).strip()
    if label == "BENIGN":
        return "BENIGN"
    if label.startswith("DoS") or label == "DDoS":
        return "DDoS"
    if label == "PortScan":
        return "PortScan"
    if "Patator" in label:
        return "BruteForce"
    if label.startswith("Web Attack"):
        return "WebAttack"
    if label == "Bot":
        return "Botnet"
    return None  # rare classes (Infiltration, Heartbleed) are skipped


# Services that run on UDP. The CICIDS2017 "MachineLearningCSV" files have no protocol
# column, so we infer it from the port instead of calling everything TCP.
UDP_PORTS = {53, 67, 68, 69, 123, 137, 138, 161, 500, 514, 1900, 5353, 5355}


def _as_paths(paths) -> list[Path]:
    """Accept one file, several files or a folder and return a list of CSV files."""
    if isinstance(paths, (str, Path)):
        paths = [paths]
    files: list[Path] = []
    for item in paths:
        item = Path(item).expanduser()
        if item.is_dir():  # "._name.csv" are macOS helper files, not data
            files += sorted(f for f in item.glob("*.csv") if not f.name.startswith("._"))
        else:
            files.append(item)
    if not files:
        raise FileNotFoundError(f"No CSV files found in {paths}")
    return files


def balanced_sample(df: pd.DataFrame, max_rows: int | None, benign_share: float = 0.5,
                    seed: int = 42) -> pd.DataFrame:
    """
    Choose at most `max_rows` rows so that every attack type is represented.

    The datasets are ordered by time and mostly normal traffic, so reading only the first
    rows can miss an attack completely. We sample from the WHOLE file: about half
    normal traffic, and the other half shared between the attack types. Rare attacks
    keep all their rows and the space they leave is given to the common ones.
    """
    if not max_rows or len(df) <= max_rows:
        return df.reset_index(drop=True)
    counts = df["label"].value_counts()
    attacks = counts.drop("BENIGN", errors="ignore").sort_values()
    quota = {}
    left = max_rows - int(min(counts.get("BENIGN", 0), max_rows * benign_share))
    for i, (label, available) in enumerate(attacks.items()):
        quota[label] = int(min(available, left // (len(attacks) - i)))
        left -= quota[label]
    if "BENIGN" in counts:
        quota["BENIGN"] = int(min(counts["BENIGN"], max_rows - sum(quota.values())))
    parts = [df[df["label"] == label].sample(n, random_state=seed) for label, n in quota.items() if n]
    return pd.concat(parts, ignore_index=True)


def load_cicids(paths, max_rows: int | None = 60_000) -> pd.DataFrame:
    """Load one or more CICIDS2017 CSV files (or a folder of them)."""
    frames = []
    for path in _as_paths(paths):
        # latin-1 because the web-attack labels contain a non-UTF-8 dash
        df = pd.read_csv(path, low_memory=False, encoding="latin-1",
                         usecols=lambda c: c.strip() in CICIDS_COLUMNS)
        df.columns = df.columns.str.strip()  # CICIDS headers have extra spaces
        missing = [c for c in CICIDS_COLUMNS if c not in df.columns]
        if missing:
            raise ValueError(f"{path.name} is not a CICIDS2017 CSV (missing {', '.join(missing[:3])})")
        df = df.rename(columns=CICIDS_COLUMNS)
        df["label"] = df["label"].map(map_cicids_label)
        frames.append(df.dropna(subset=["label"]))
    df = pd.concat(frames, ignore_index=True)
    df["duration"] = pd.to_numeric(df["duration"], errors="coerce") / 1_000_000  # microseconds -> seconds
    df["protocol_num"] = np.where(df["dst_port"].isin(UDP_PORTS), 17, 6)
    # Clean BEFORE sampling: repeated rows would waste the row budget
    return balanced_sample(clean_dataframe(df), max_rows)


# ---------------------------------------------------------------- UNSW-NB15
UNSW_LABELS = {
    "Normal": "BENIGN", "DoS": "DDoS", "Reconnaissance": "PortScan",
    "Exploits": "WebAttack", "Backdoor": "Botnet", "Backdoors": "Botnet",
}


def load_unsw(paths, max_rows: int | None = 60_000) -> pd.DataFrame:
    """Load one or more UNSW-NB15 train/test CSV files (or a folder of them)."""
    raw = pd.concat([pd.read_csv(p, low_memory=False, encoding="utf-8-sig") for p in _as_paths(paths)],
                    ignore_index=True)
    raw.columns = raw.columns.str.strip()
    missing = [c for c in ("dur", "spkts", "dpkts", "sbytes", "dbytes", "proto", "attack_cat")
               if c not in raw.columns]
    if missing:
        raise ValueError(f"Not a UNSW-NB15 train/test CSV (missing {', '.join(missing)})")

    def column(name, default):
        return raw[name] if name in raw.columns else pd.Series(default, index=raw.index)

    df = pd.DataFrame(index=raw.index)
    df["duration"] = raw["dur"]
    df["fwd_packets"] = raw["spkts"]
    df["bwd_packets"] = raw["dpkts"]
    df["fwd_bytes"] = raw["sbytes"]
    df["bwd_bytes"] = raw["dbytes"]
    total_bytes = raw["sbytes"] + raw["dbytes"]
    total_pkts = (raw["spkts"] + raw["dpkts"]).clip(lower=1)
    df["flow_bytes_per_s"] = total_bytes / raw["dur"].clip(lower=1e-3)
    df["flow_packets_per_s"] = total_pkts / raw["dur"].clip(lower=1e-3)
    df["syn_count"] = (column("synack", 0) > 0).astype(int)
    df["ack_count"] = (column("ackdat", 0) > 0).astype(int)
    df["rst_count"] = (column("state", "") == "RST").astype(int)
    df["fin_count"] = (column("state", "") == "FIN").astype(int)
    df["avg_packet_size"] = total_bytes / total_pkts
    df["dst_port"] = 0  # the official train/test CSVs have no port column
    df["protocol_num"] = raw["proto"].astype(str).str.upper().map(PROTOCOL_NUM).fillna(0)
    df["label"] = raw["attack_cat"].fillna("Normal").astype(str).str.strip().map(UNSW_LABELS)
    return balanced_sample(clean_dataframe(df.dropna(subset=["label"])), max_rows)


# ---------------------------------------------------------------- Cleaning
def clean_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Data cleaning: remove infinity, missing values, duplicates and negative numbers."""
    # Public datasets occasionally contain whitespace, placeholders, or mixed
    # numeric types.  Convert those safely before applying numeric operations;
    # unparseable values become missing rows rather than crashing training.
    df = df.copy()
    df[FEATURES] = df[FEATURES].apply(pd.to_numeric, errors="coerce")
    df = df.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATURES)
    df = df.drop_duplicates()
    df[FEATURES] = df[FEATURES].clip(lower=0)
    return df.reset_index(drop=True)


def transform(df: pd.DataFrame) -> np.ndarray:
    """Turns the feature columns into the number grid the model sees (before scaling)."""
    x = df[FEATURES].astype(float).copy()
    for col in LOG_FEATURES:
        x[col] = np.log1p(x[col])
    return x.values


def flows_to_frame(flows: list[dict]) -> pd.DataFrame:
    """Converts flows (Python dicts) into a table with the right columns."""
    rows = []
    for flow in flows:
        row = {f: float(flow.get(f, 0) or 0) for f in FEATURES}
        if "protocol_num" not in flow:
            row["protocol_num"] = PROTOCOL_NUM.get(str(flow.get("protocol", "TCP")).upper(), 0)
        rows.append(row)
    return pd.DataFrame(rows, columns=FEATURES)


def flow_to_frame(flow: dict) -> pd.DataFrame:
    return flows_to_frame([flow])
