"""Module 7: Multi-algorithm AI detection, dual-dataset preprocessing, HDF5 model storage,
attack classification, behavioral analysis, and prediction workflows."""

from __future__ import annotations

import csv
import io
import json
import os
import pickle
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from dotenv import dotenv_values
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AuditLog, SecurityAlert
from app.services.anomaly_detection import build_anomaly_analysis
from app.services.intrusion_prediction import (
    CHUNK_SIZE,
    FEATURES,
    LABEL_COLUMN,
    WINDOW_OPTIONS,
    _daily_network_history,
    _historical_recurrence,
    _live_feature_rows,
    get_model_status as get_module4_model_status,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CIC_DATASET = REPO_ROOT / "ml" / "data" / "raw" / "extracted" / "cic.csv"
RAW_DATA_DIR = REPO_ROOT / "ml" / "data" / "raw"
ARTIFACTS_DIR = REPO_ROOT / "ml" / "artifacts"
MODEL_H5_PATH = ARTIFACTS_DIR / "module7_ai_detection_model.h5"

# CIC-DDoS dataset (cic_ddos.csv) — CIC-IDS format with DDoS label
DEFAULT_CIC_DDOS_DATASET = RAW_DATA_DIR / "cic_ddos.csv"

# Column name map from CIC-DDoS CSV (after stripping spaces) to the 11 shared features
CIC_DDOS_COLUMN_MAP = {
    "destination port": "Dst Port",
    "flow duration": "Flow Duration",
    "total fwd packets": "Tot Fwd Pkts",
    "total backward packets": "Tot Bwd Pkts",
    "total length of fwd packets": "TotLen Fwd Pkts",
    "total length of bwd packets": "TotLen Bwd Pkts",
    "flow bytes/s": "Flow Byts/s",
    "flow packets/s": "Flow Pkts/s",
    "packet length mean": "Pkt Len Mean",
    "packet length std": "Pkt Len Std",
}

# UNSW service-name → destination port number heuristic
UNSW_SERVICE_TO_PORT = {
    "http": 80,
    "https": 443,
    "ftp": 21,
    "ftp-data": 20,
    "ssh": 22,
    "smtp": 25,
    "dns": 53,
    "dhcp": 67,
    "pop3": 110,
    "imap": 143,
    "snmp": 161,
    "ldap": 389,
    "ssl": 443,
    "irc": 6667,
}

MAX_ROWS_PER_DATASET = 150_000
MAX_CV_ROWS = 24_000
CV_FOLDS = 5

PROTOCOL_NAME_TO_CODE = {
    "tcp": 6,
    "udp": 17,
    "icmp": 1,
    "icmpv6": 58,
    "arp": 0,
    "igmp": 2,
    "sctp": 132,
    "gre": 47,
    "esp": 50,
}

ALGORITHM_COLORS = {
    "Random Forest": "#34d399",
    "Decision Tree": "#f59e0b",
    "K-Nearest Neighbors (KNN)": "#38bdf8",
    "Logistic Regression": "#a78bfa",
    "Hist Gradient Boosting": "#fb7185",
    "Neural Network (MLP)": "#2dd4bf",
}

UNSW_COLUMN_MAP = {
    "dsport": "Dst Port",
    "dport": "Dst Port",
    "proto": "Protocol",
    "dur": "Flow Duration",
    "spkts": "Tot Fwd Pkts",
    "dpkts": "Tot Bwd Pkts",
    "sbytes": "TotLen Fwd Pkts",
    "dbytes": "TotLen Bwd Pkts",
    "rate": "Flow Pkts/s",
    "sload": "sload",
    "dload": "dload",
    "smean": "smean",
    "dmean": "dmean",
    "smeansz": "smean",
    "dmeansz": "dmean",
    "attack_cat": "attack_cat",
    "label": "label",
}


def _env_value(name: str) -> str | None:
    return os.getenv(name) or dotenv_values(REPO_ROOT / "backend" / ".env").get(name)


def _cic_dataset_path() -> Path:
    configured = _env_value("CIC_DATASET_PATH") or _env_value("INTRUSION_DATASET_PATH")
    if not configured:
        return DEFAULT_CIC_DATASET
    candidate = Path(configured).expanduser()
    return (candidate if candidate.is_absolute() else REPO_ROOT / candidate).resolve()


def _cic_ddos_dataset_path() -> Path | None:
    """Return path to the CIC-DDoS CSV (cic_ddos.csv) if it exists."""
    configured = _env_value("CIC_DDOS_DATASET_PATH")
    if configured:
        candidate = Path(configured).expanduser()
        return (candidate if candidate.is_absolute() else REPO_ROOT / candidate).resolve()
    if DEFAULT_CIC_DDOS_DATASET.is_file():
        return DEFAULT_CIC_DDOS_DATASET
    # Also scan raw dir for any file with 'ddos' in the name
    if RAW_DATA_DIR.is_dir():
        for pattern in ("*ddos*.csv", "*DDoS*.csv", "*DDOS*.csv"):
            matches = sorted(RAW_DATA_DIR.glob(pattern))
            if matches:
                return matches[0].resolve()
    return None


def _unsw_dataset_path() -> Path | None:
    configured = _env_value("UNSW_DATASET_PATH")
    if configured:
        candidate = Path(configured).expanduser()
        return (candidate if candidate.is_absolute() else REPO_ROOT / candidate).resolve()
    if RAW_DATA_DIR.is_dir():
        for pattern in ("*unsw*.csv", "*UNSW*.csv", "*nb15*.csv", "*NB15*.csv"):
            matches = sorted(RAW_DATA_DIR.rglob(pattern))
            if matches:
                return matches[0].resolve()
    return None


def _normalize_attack_label(raw_label: Any) -> str:
    text = str(raw_label or "").strip()
    if not text or text.lower() in {"nan", "none", "null", "0"}:
        return "Benign"
    lowered = text.lower()
    if lowered in {"benign", "normal"}:
        return "Benign"
    if lowered == "ddos" or "ddos" in lowered:
        return "DDoS"
    if "ftp" in lowered and "brute" in lowered:
        return "FTP-BruteForce"
    if "ssh" in lowered and "brute" in lowered:
        return "SSH-Bruteforce"
    if "dos" in lowered:
        return text if len(text) <= 40 else "DoS"
    return text


def classify_attack_label(label: str) -> dict[str, Any]:
    cleaned = _normalize_attack_label(label)
    lowered = cleaned.lower()
    if lowered == "benign":
        return {
            "is_risky": False,
            "risk_label": "BENIGN",
            "attack_type": "Benign",
            "attack_group": "Normal Traffic",
            "ddos_or_other": "Not an Attack",
        }
    if "ddos" in lowered:
        group, ddos_or_other = "DDoS", "DDoS"
    elif "dos" in lowered:
        group, ddos_or_other = "DoS", "Other Attack"
    elif "brute" in lowered:
        group, ddos_or_other = "Brute Force", "Other Attack"
    elif "scan" in lowered or "recon" in lowered:
        group, ddos_or_other = "Reconnaissance", "Other Attack"
    elif "bot" in lowered:
        group, ddos_or_other = "Botnet", "Other Attack"
    elif "web" in lowered or "sql" in lowered or "xss" in lowered:
        group, ddos_or_other = "Web Attack", "Other Attack"
    elif "infiltration" in lowered:
        group, ddos_or_other = "Infiltration", "Other Attack"
    elif "exploit" in lowered or "fuzzer" in lowered or "shellcode" in lowered or "worm" in lowered or "backdoor" in lowered:
        group, ddos_or_other = "Exploit / Malware", "Other Attack"
    else:
        group, ddos_or_other = "Other Attack", "Other Attack"
    return {
        "is_risky": True,
        "risk_label": "RISKY",
        "attack_type": cleaned,
        "attack_group": group,
        "ddos_or_other": ddos_or_other,
    }


def _ddos_behavioral_heuristic(features: dict[str, float]) -> dict[str, Any]:
    pkt_rate = float(features.get("Flow Pkts/s") or 0.0)
    byte_rate = float(features.get("Flow Byts/s") or 0.0)
    fwd = float(features.get("Tot Fwd Pkts") or 0.0)
    bwd = float(features.get("Tot Bwd Pkts") or 0.0)
    duration_us = float(features.get("Flow Duration") or 0.0)
    asymmetry = fwd / max(bwd, 1.0)
    suspected = (pkt_rate >= 1000 and fwd >= 20 and asymmetry >= 3.0) or (
        byte_rate >= 500_000 and duration_us <= 2_000_000 and fwd >= 25
    )
    reasons = []
    if pkt_rate >= 1000:
        reasons.append(f"high packet rate ({round(pkt_rate)} pkt/s)")
    if byte_rate >= 500_000:
        reasons.append(f"high byte rate ({round(byte_rate)} B/s)")
    if asymmetry >= 3.0 and fwd >= 20:
        reasons.append(f"strong forward asymmetry ({round(asymmetry, 1)}x)")
    return {
        "suspected_ddos_behavior": bool(suspected),
        "heuristic_only": True,
        "reason": "; ".join(reasons) if reasons else "No flood-burst pattern observed.",
    }


def get_datasets_status() -> list[dict[str, Any]]:
    statuses: list[dict[str, Any]] = []

    cic_path = _cic_dataset_path()
    cic_entry: dict[str, Any] = {
        "name": "CIC-IDS-2018",
        "file_name": cic_path.name,
        "available": cic_path.is_file(),
        "size_bytes": cic_path.stat().st_size if cic_path.is_file() else 0,
        "ready": False,
        "status": "MISSING",
        "message": "CIC dataset CSV not found. Place it at ml/data/raw/extracted/cic.csv or set CIC_DATASET_PATH.",
    }
    if cic_path.is_file():
        try:
            with cic_path.open("r", encoding="utf-8-sig", newline="") as stream:
                header = [col.strip() for col in next(csv.reader(stream))]
            missing = sorted(set(FEATURES + [LABEL_COLUMN]) - set(header))
            if not missing:
                cic_entry.update(
                    ready=True,
                    status="READY",
                    columns_count=len(header),
                    message="CIC-IDS-2018 CSV matches the shared 11-feature live-flow contract.",
                )
            else:
                cic_entry.update(
                    status="SCHEMA_MISMATCH",
                    missing_columns=missing,
                    message=f"Missing required columns: {', '.join(missing[:6])}.",
                )
        except Exception as exc:
            cic_entry.update(status="READ_ERROR", message=f"Could not inspect CIC CSV: {exc}")
    statuses.append(cic_entry)

    # CIC-DDoS dataset status
    cic_ddos_path = _cic_ddos_dataset_path()
    cic_ddos_entry: dict[str, Any] = {
        "name": "CIC-DDoS (cic_ddos.csv)",
        "file_name": cic_ddos_path.name if cic_ddos_path else None,
        "available": bool(cic_ddos_path and cic_ddos_path.is_file()),
        "size_bytes": cic_ddos_path.stat().st_size if cic_ddos_path and cic_ddos_path.is_file() else 0,
        "ready": False,
        "status": "MISSING",
        "message": (
            "CIC-DDoS CSV not found. Place cic_ddos.csv under ml/data/raw/ or set CIC_DDOS_DATASET_PATH."
        ),
    }
    if cic_ddos_path and cic_ddos_path.is_file():
        try:
            with cic_ddos_path.open("r", encoding="utf-8-sig", newline="") as stream:
                raw_header = [col.strip() for col in next(csv.reader(stream))]
            lower_header = [c.lower() for c in raw_header]
            has_label = "label" in lower_header
            has_dst_port = "destination port" in lower_header
            if has_label and has_dst_port:
                cic_ddos_entry.update(
                    ready=True,
                    status="READY",
                    columns_count=len(raw_header),
                    message="CIC-DDoS CSV detected with Destination Port and Label columns — DDoS labels included.",
                )
            else:
                cic_ddos_entry.update(
                    status="SCHEMA_MISMATCH",
                    message="CIC-DDoS CSV missing Label or Destination Port column.",
                )
        except Exception as exc:
            cic_ddos_entry.update(status="READ_ERROR", message=f"Could not inspect CIC-DDoS CSV: {exc}")
    statuses.append(cic_ddos_entry)

    unsw_path = _unsw_dataset_path()
    unsw_entry: dict[str, Any] = {
        "name": "UNSW-NB15",
        "file_name": unsw_path.name if unsw_path else None,
        "available": bool(unsw_path and unsw_path.is_file()),
        "size_bytes": unsw_path.stat().st_size if unsw_path and unsw_path.is_file() else 0,
        "ready": False,
        "status": "MISSING",
        "message": (
            "UNSW-NB15 CSV not found locally. Training will fall back to CIC-IDS-2018 automatically. "
            "Place UNSW-NB15 CSV under ml/data/raw/ or set UNSW_DATASET_PATH to combine both datasets."
        ),
    }
    if unsw_path and unsw_path.is_file():
        try:
            with unsw_path.open("r", encoding="utf-8-sig", newline="") as stream:
                header = [col.strip().lower() for col in next(csv.reader(stream))]
            has_label = "attack_cat" in header or "label" in header
            has_core = ("spkts" in header and "dpkts" in header) or ("sbytes" in header and "dbytes" in header)
            if has_label and has_core:
                unsw_entry.update(
                    ready=True,
                    status="READY",
                    columns_count=len(header),
                    message="UNSW-NB15 CSV detected and compatible with feature mapping.",
                )
            else:
                unsw_entry.update(
                    status="SCHEMA_MISMATCH",
                    message="UNSW-NB15 CSV does not contain expected columns (spkts/dpkts/sbytes/dbytes and attack_cat/label).",
                )
        except Exception as exc:
            unsw_entry.update(status="READ_ERROR", message=f"Could not inspect UNSW-NB15 CSV: {exc}")
    statuses.append(unsw_entry)
    return statuses


def _load_cic_samples(path: Path, max_rows: int = MAX_ROWS_PER_DATASET):
    import numpy as np
    import pandas as pd

    load_columns = FEATURES + [LABEL_COLUMN]
    frames = []
    labels_list = []
    label_counts: Counter[str] = Counter()
    rows_scanned = 0
    rows_sampled = 0
    per_chunk_cap = 10_000

    for chunk_idx, chunk in enumerate(
        pd.read_csv(path, usecols=load_columns, chunksize=CHUNK_SIZE, encoding="utf-8-sig", low_memory=False)
    ):
        chunk.columns = [str(c).strip() for c in chunk.columns]
        raw_labels = chunk[LABEL_COLUMN].astype("string").str.strip()
        valid = raw_labels.notna() & raw_labels.ne("") & raw_labels.ne("Label")
        if not valid.any():
            continue
        cleaned_labels = raw_labels[valid].map(_normalize_attack_label)
        rows_scanned += len(cleaned_labels)
        label_counts.update(cleaned_labels.value_counts().to_dict())

        feat = chunk.loc[valid, FEATURES].copy()
        for col in FEATURES:
            feat[col] = pd.to_numeric(feat[col], errors="coerce")
        feat = feat.replace([np.inf, -np.inf], np.nan)
        usable = feat.notna().any(axis=1)
        feat = feat.loc[usable]
        cleaned_labels = cleaned_labels.loc[usable]
        if not len(feat):
            continue

        remaining = max_rows - rows_sampled
        if remaining <= 0:
            continue
        take = min(per_chunk_cap, remaining, len(feat))
        # Balanced sampling inside chunk so minority attack types are preserved
        sampled_parts = []
        class_values = cleaned_labels.unique()
        per_class = max(1, take // max(len(class_values), 1))
        for cls in class_values:
            idx = cleaned_labels[cleaned_labels == cls].index
            n_pick = min(per_class, len(idx))
            sampled_parts.append(feat.loc[idx].sample(n=n_pick, random_state=42 + chunk_idx))
        sampled = pd.concat(sampled_parts)
        if len(sampled) < take:
            leftover = feat.drop(index=sampled.index, errors="ignore")
            if len(leftover):
                extra = leftover.sample(n=min(take - len(sampled), len(leftover)), random_state=100 + chunk_idx)
                sampled = pd.concat([sampled, extra])
        frames.append(sampled)
        labels_list.append(cleaned_labels.loc[sampled.index])
        rows_sampled += len(sampled)

    if not frames:
        raise ValueError("No usable rows found in CIC-IDS-2018 CSV.")
    return pd.concat(frames, ignore_index=True), pd.concat(labels_list, ignore_index=True), rows_scanned, dict(label_counts)


def _load_cic_ddos_samples(path: Path, max_rows: int = MAX_ROWS_PER_DATASET):
    """Load and preprocess the CIC-DDoS CSV (cic_ddos.csv).

    The file uses CIC-IDS format with column names like 'Destination Port',
    'Flow Duration', etc. (sometimes with leading/trailing spaces) and a
    'Label' column containing 'BENIGN' and 'DDoS'.
    """
    import numpy as np
    import pandas as pd

    frames = []
    labels_list = []
    label_counts: Counter[str] = Counter()
    rows_scanned = 0
    rows_sampled = 0
    per_chunk_cap = 10_000

    for chunk_idx, chunk in enumerate(
        pd.read_csv(path, chunksize=CHUNK_SIZE, encoding="utf-8-sig", low_memory=False)
    ):
        # Strip all column name spaces
        chunk.columns = [str(c).strip() for c in chunk.columns]
        lower_to_orig = {c.lower(): c for c in chunk.columns}

        # Find label column
        label_col = lower_to_orig.get("label")
        if label_col is None:
            continue
        raw_labels = chunk[label_col].astype("string").str.strip()
        valid = raw_labels.notna() & raw_labels.ne("") & raw_labels.ne("Label")
        if not valid.any():
            continue

        cleaned_labels = raw_labels[valid].map(_normalize_attack_label)
        rows_scanned += len(cleaned_labels)
        label_counts.update(cleaned_labels.value_counts().to_dict())

        def col_num(key: str, default: float = 0.0) -> "pd.Series":
            orig = lower_to_orig.get(key.lower())
            if orig:
                return pd.to_numeric(chunk.loc[valid, orig], errors="coerce").fillna(default)
            return pd.Series(default, index=chunk.index[valid], dtype="float64")

        dst_port = col_num("destination port", 0.0)
        flow_dur = col_num("flow duration", 0.0)   # microseconds already in CIC
        fwd_pkts = col_num("total fwd packets", 0.0).clip(lower=0.0)
        bwd_pkts = col_num("total backward packets", 0.0).clip(lower=0.0)
        fwd_bytes = col_num("total length of fwd packets", 0.0).clip(lower=0.0)
        bwd_bytes = col_num("total length of bwd packets", 0.0).clip(lower=0.0)
        flow_byts_s = col_num("flow bytes/s", 0.0)
        flow_pkts_s = col_num("flow packets/s", 0.0)
        pkt_mean = col_num("packet length mean", 0.0)
        pkt_std = col_num("packet length std", 0.0)

        # Protocol: CIC-DDoS doesn't have a protocol column → default TCP=6
        proto = pd.Series(6.0, index=chunk.index[valid], dtype="float64")

        mapped = pd.DataFrame(
            {
                "Dst Port": dst_port,
                "Protocol": proto,
                "Flow Duration": flow_dur,
                "Tot Fwd Pkts": fwd_pkts,
                "Tot Bwd Pkts": bwd_pkts,
                "TotLen Fwd Pkts": fwd_bytes,
                "TotLen Bwd Pkts": bwd_bytes,
                "Flow Pkts/s": flow_pkts_s,
                "Flow Byts/s": flow_byts_s,
                "Pkt Len Mean": pkt_mean,
                "Pkt Len Std": pkt_std,
            },
            index=chunk.index[valid],
        ).replace([np.inf, -np.inf], np.nan)

        usable = mapped.notna().any(axis=1)
        mapped = mapped.loc[usable]
        cleaned_labels = cleaned_labels.loc[usable]
        remaining = max_rows - rows_sampled
        if remaining <= 0 or not len(mapped):
            continue
        take = min(per_chunk_cap, remaining, len(mapped))
        # Balanced sampling to keep both BENIGN and DDoS
        sampled_parts = []
        class_values = cleaned_labels.unique()
        per_class = max(1, take // max(len(class_values), 1))
        for cls in class_values:
            idx = cleaned_labels[cleaned_labels == cls].index
            n_pick = min(per_class, len(idx))
            sampled_parts.append(mapped.loc[idx].sample(n=n_pick, random_state=300 + chunk_idx))
        sampled = pd.concat(sampled_parts)
        if len(sampled) < take:
            leftover = mapped.drop(index=sampled.index, errors="ignore")
            if len(leftover):
                extra = leftover.sample(n=min(take - len(sampled), len(leftover)), random_state=400 + chunk_idx)
                sampled = pd.concat([sampled, extra])
        frames.append(sampled)
        labels_list.append(cleaned_labels.loc[sampled.index])
        rows_sampled += len(sampled)

    if not frames:
        raise ValueError("No usable rows found in CIC-DDoS CSV.")
    return pd.concat(frames, ignore_index=True), pd.concat(labels_list, ignore_index=True), rows_scanned, dict(label_counts)


def _load_unsw_samples(path: Path, max_rows: int = MAX_ROWS_PER_DATASET):
    import numpy as np
    import pandas as pd

    frames = []
    labels_list = []
    label_counts: Counter[str] = Counter()
    rows_scanned = 0
    rows_sampled = 0
    per_chunk_cap = 10_000

    for chunk_idx, chunk in enumerate(pd.read_csv(path, chunksize=CHUNK_SIZE, encoding="utf-8-sig", low_memory=False)):
        lower_cols = {str(c).strip().lower(): c for c in chunk.columns}
        if "attack_cat" in lower_cols:
            raw_labels = chunk[lower_cols["attack_cat"]].astype("string").str.strip()
            if "label" in lower_cols:
                bin_label = pd.to_numeric(chunk[lower_cols["label"]], errors="coerce").fillna(0)
                raw_labels = raw_labels.where(raw_labels.notna() & raw_labels.ne(""), np.where(bin_label == 1, "Other Attack", "Benign"))
        elif "label" in lower_cols:
            bin_label = pd.to_numeric(chunk[lower_cols["label"]], errors="coerce").fillna(0)
            raw_labels = pd.Series(np.where(bin_label == 1, "Other Attack", "Benign"), index=chunk.index)
        else:
            raise ValueError("UNSW-NB15 CSV lacks both attack_cat and label columns.")

        cleaned_labels = raw_labels.map(_normalize_attack_label)
        rows_scanned += len(cleaned_labels)
        label_counts.update(cleaned_labels.value_counts().to_dict())

        def col_num(key: str, default: float = 0.0):
            if key in lower_cols:
                return pd.to_numeric(chunk[lower_cols[key]], errors="coerce").fillna(default)
            return pd.Series(default, index=chunk.index, dtype="float64")

        dur_sec = col_num("dur", 0.0).clip(lower=0.0)
        rate_dur = dur_sec.clip(lower=0.001)
        spkts = col_num("spkts", 0.0).clip(lower=0.0)
        dpkts = col_num("dpkts", 0.0).clip(lower=0.0)
        sbytes = col_num("sbytes", 0.0).clip(lower=0.0)
        dbytes = col_num("dbytes", 0.0).clip(lower=0.0)
        tot_pkts = (spkts + dpkts).clip(lower=1.0)
        tot_bytes = sbytes + dbytes

        if "proto" in lower_cols:
            proto_series = chunk[lower_cols["proto"]].astype("string").str.strip().str.lower().map(PROTOCOL_NAME_TO_CODE).fillna(0)
        else:
            proto_series = pd.Series(6, index=chunk.index, dtype="float64")

        smean = col_num("smean", 0.0) if "smean" in lower_cols else col_num("smeansz", 0.0)
        dmean = col_num("dmean", 0.0) if "dmean" in lower_cols else col_num("dmeansz", 0.0)
        pkt_mean = ((smean + dmean) / 2.0).where((smean + dmean) > 0, tot_bytes / tot_pkts)
        pkt_std = (smean - dmean).abs() / 2.0

        sload = col_num("sload", 0.0)
        dload = col_num("dload", 0.0)
        bytes_per_sec = ((sload + dload) / 8.0).where((sload + dload) > 0, tot_bytes / rate_dur)
        pkts_per_sec = col_num("rate", 0.0) if "rate" in lower_cols else ((spkts + dpkts) / rate_dur)

        # Destination port: dsport or dport; fall back to service-name → port heuristic
        if "dsport" in lower_cols:
            dst_port = col_num("dsport", 0.0)
        elif "dport" in lower_cols:
            dst_port = col_num("dport", 0.0)
        elif "service" in lower_cols:
            svc = chunk[lower_cols["service"]].astype("string").str.strip().str.lower()
            dst_port = svc.map(UNSW_SERVICE_TO_PORT).fillna(0).astype("float64")
        else:
            dst_port = pd.Series(0.0, index=chunk.index, dtype="float64")

        mapped = pd.DataFrame(
            {
                "Dst Port": dst_port,
                "Protocol": proto_series.astype("float64"),
                "Flow Duration": dur_sec * 1_000_000.0,
                "Tot Fwd Pkts": spkts,
                "Tot Bwd Pkts": dpkts,
                "TotLen Fwd Pkts": sbytes,
                "TotLen Bwd Pkts": dbytes,
                "Flow Pkts/s": pkts_per_sec,
                "Flow Byts/s": bytes_per_sec,
                "Pkt Len Mean": pkt_mean,
                "Pkt Len Std": pkt_std,
            },
            index=chunk.index,
        ).replace([np.inf, -np.inf], np.nan)

        usable = mapped.notna().any(axis=1)
        mapped = mapped.loc[usable]
        cleaned_labels = cleaned_labels.loc[usable]
        remaining = max_rows - rows_sampled
        if remaining <= 0 or not len(mapped):
            continue
        take = min(per_chunk_cap, remaining, len(mapped))
        sampled = mapped.sample(n=take, random_state=200 + chunk_idx)
        frames.append(sampled)
        labels_list.append(cleaned_labels.loc[sampled.index])
        rows_sampled += len(sampled)

    if not frames:
        raise ValueError("No usable rows found in UNSW-NB15 CSV.")
    return pd.concat(frames, ignore_index=True), pd.concat(labels_list, ignore_index=True), rows_scanned, dict(label_counts)


def _save_h5_artifact(
    model: Any,
    metadata: dict[str, Any],
    medians: dict[str, float],
    class_names: list[str],
) -> dict[str, Any]:
    import h5py
    import numpy as np

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    buffer = io.BytesIO()
    pickle.dump(model, buffer, protocol=pickle.HIGHEST_PROTOCOL)
    model_bytes = np.frombuffer(buffer.getvalue(), dtype=np.uint8)
    metadata_bytes = np.frombuffer(json.dumps(metadata, indent=2).encode("utf-8"), dtype=np.uint8)
    median_array = np.asarray([float(medians.get(name, 0.0)) for name in FEATURES], dtype=np.float64)

    with h5py.File(MODEL_H5_PATH, "w") as h5:
        h5.attrs["format"] = "HDF5 (.h5)"
        h5.attrs["module"] = "Module 7 - AI Detection"
        h5.attrs["algorithm"] = str(metadata["winning_algorithm"])
        h5.attrs["accuracy"] = float(metadata["winning_metrics"]["accuracy"])
        h5.attrs["f1_score"] = float(metadata["winning_metrics"]["f1_score"])
        h5.attrs["recall"] = float(metadata["winning_metrics"]["recall"])
        h5.attrs["trained_at"] = str(metadata["trained_at"])
        h5.attrs["storage_note"] = (
            "Saved in HDF5 (.h5) format via h5py containing the winning scikit-learn model, "
            "preprocessing medians, class labels, and full benchmark metadata."
        )
        h5.create_dataset("model_pickle", data=model_bytes, compression="gzip")
        h5.create_dataset("metadata_json", data=metadata_bytes, compression="gzip")
        h5.create_dataset("feature_medians", data=median_array)
        string_dt = h5py.string_dtype(encoding="utf-8")
        h5.create_dataset("feature_names", data=FEATURES, dtype=string_dt)
        h5.create_dataset("class_names", data=class_names, dtype=string_dt)

    return {
        "file_name": MODEL_H5_PATH.name,
        "relative_path": "ml/artifacts/module7_ai_detection_model.h5",
        "size_bytes": MODEL_H5_PATH.stat().st_size,
        "format": "HDF5 (.h5)",
    }


def _load_h5_metadata() -> dict[str, Any] | None:
    if not MODEL_H5_PATH.is_file():
        return None
    import h5py

    with h5py.File(MODEL_H5_PATH, "r") as h5:
        raw = bytes(h5["metadata_json"][()]).decode("utf-8")
        metadata = json.loads(raw)
        metadata["artifact"] = {
            "file_name": MODEL_H5_PATH.name,
            "relative_path": "ml/artifacts/module7_ai_detection_model.h5",
            "size_bytes": MODEL_H5_PATH.stat().st_size,
            "format": str(h5.attrs.get("format", "HDF5 (.h5)")),
            "datasets": list(h5.keys()),
            "attributes": {key: str(val) for key, val in h5.attrs.items()},
        }
        return metadata


def _load_h5_model():
    import h5py

    with h5py.File(MODEL_H5_PATH, "r") as h5:
        model_bytes = bytes(h5["model_pickle"][()])
        model = pickle.loads(model_bytes)
        feature_names = [
            item.decode("utf-8") if isinstance(item, bytes) else str(item)
            for item in h5["feature_names"][()]
        ]
        class_names = [
            item.decode("utf-8") if isinstance(item, bytes) else str(item)
            for item in h5["class_names"][()]
        ]
        medians = {
            name: float(val) for name, val in zip(feature_names, h5["feature_medians"][()])
        }
        metadata = json.loads(bytes(h5["metadata_json"][()]).decode("utf-8"))
    return model, feature_names, class_names, medians, metadata


def get_h5_artifact_info() -> dict[str, Any]:
    if not MODEL_H5_PATH.is_file():
        return {
            "available": False,
            "file_name": MODEL_H5_PATH.name,
            "message": "No Module 7 .h5 artifact has been generated yet. Run model training as Administrator.",
        }
    try:
        import h5py

        with h5py.File(MODEL_H5_PATH, "r") as h5:
            datasets = [
                {
                    "name": name,
                    "shape": list(h5[name].shape),
                    "dtype": str(h5[name].dtype),
                }
                for name in h5.keys()
            ]
            attributes = {k: (v.item() if hasattr(v, "item") else v) for k, v in h5.attrs.items()}
        return {
            "available": True,
            "file_name": MODEL_H5_PATH.name,
            "relative_path": "ml/artifacts/module7_ai_detection_model.h5",
            "size_bytes": MODEL_H5_PATH.stat().st_size,
            "datasets": datasets,
            "attributes": {k: str(v) for k, v in attributes.items()},
        }
    except Exception as exc:
        return {"available": False, "file_name": MODEL_H5_PATH.name, "message": f"Failed to inspect .h5 file: {exc}"}


def get_model_status() -> dict[str, Any]:
    datasets = get_datasets_status()
    ready_datasets = [d["name"] for d in datasets if d["ready"]]
    module4 = get_module4_model_status()

    try:
        import h5py  # noqa: F401
    except ImportError:
        return {
            "status": "DEPENDENCIES_MISSING",
            "trained_at": None,
            "winning_algorithm": None,
            "winning_metrics": None,
            "comparisons": [],
            "datasets": datasets,
            "module4_reuse": module4,
            "message": "Install h5py and ML dependencies (pip install -r backend/requirements.txt).",
        }

    if not MODEL_H5_PATH.is_file():
        return {
            "status": "READY_TO_TRAIN" if ready_datasets else "DATASET_UNAVAILABLE",
            "trained_at": None,
            "winning_algorithm": None,
            "winning_metrics": None,
            "comparisons": [],
            "datasets": datasets,
            "module4_reuse": module4,
            "message": (
                f"Ready to preprocess and train using: {', '.join(ready_datasets)}."
                if ready_datasets
                else "No valid UNSW-NB15 or CIC-IDS-2018 dataset found locally."
            ),
        }

    try:
        metadata = _load_h5_metadata()
        metadata["status"] = "TRAINED"
        metadata["datasets"] = datasets
        metadata["module4_reuse"] = module4
        return metadata
    except Exception as exc:
        return {
            "status": "MODEL_ARTIFACT_ERROR",
            "trained_at": None,
            "winning_algorithm": None,
            "winning_metrics": None,
            "comparisons": [],
            "datasets": datasets,
            "module4_reuse": module4,
            "message": f"Could not load saved .h5 artifact: {exc}",
        }


def _extract_feature_importances(model: Any) -> list[dict[str, Any]]:
    import numpy as np

    estimator = model
    if hasattr(model, "named_steps"):
        estimator = list(model.named_steps.values())[-1]

    raw = None
    method = None
    if hasattr(estimator, "feature_importances_"):
        raw = np.asarray(estimator.feature_importances_, dtype="float64")
        method = "Tree impurity-based feature importance"
    elif hasattr(estimator, "coef_"):
        coef = np.asarray(estimator.coef_, dtype="float64")
        raw = np.mean(np.abs(coef), axis=0) if coef.ndim > 1 else np.abs(coef)
        method = "Mean absolute standardized coefficient"
    if raw is None or len(raw) != len(FEATURES):
        return []
    total = float(raw.sum()) or 1.0
    items = [
        {"feature": name, "importance": round(float(val / total * 100.0), 2), "method": method}
        for name, val in zip(FEATURES, raw)
    ]
    items.sort(key=lambda item: item["importance"], reverse=True)
    return items


def train_and_compare_models() -> dict[str, Any]:
    try:
        import h5py  # noqa: F401
        import numpy as np
        import pandas as pd
        import sklearn
        from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
        from sklearn.linear_model import LogisticRegression
        from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
        from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
        from sklearn.neighbors import KNeighborsClassifier
        from sklearn.neural_network import MLPClassifier
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import LabelEncoder, StandardScaler
        from sklearn.tree import DecisionTreeClassifier
    except ImportError as exc:
        raise RuntimeError(
            "ML dependencies (scikit-learn, pandas, numpy, h5py) are missing. Install backend/requirements.txt."
        ) from exc

    dataset_report: list[dict[str, Any]] = []
    feature_frames = []
    label_series_list = []
    combined_label_counts: Counter[str] = Counter()
    used_datasets: list[str] = []

    # 1. Try CIC-IDS-2018
    cic_path = _cic_dataset_path()
    if cic_path.is_file():
        try:
            cic_x, cic_y, scanned, counts = _load_cic_samples(cic_path, MAX_ROWS_PER_DATASET)
            feature_frames.append(cic_x)
            label_series_list.append(cic_y)
            combined_label_counts.update(counts)
            used_datasets.append("CIC-IDS-2018")
            dataset_report.append(
                {
                    "name": "CIC-IDS-2018",
                    "file_name": cic_path.name,
                    "status": "PREPROCESSED",
                    "rows_scanned": scanned,
                    "rows_sampled": len(cic_x),
                    "label_counts": counts,
                    "message": "Preprocessed successfully using the 11 shared flow features.",
                }
            )
        except Exception as exc:
            dataset_report.append(
                {
                    "name": "CIC-IDS-2018",
                    "file_name": cic_path.name,
                    "status": "FAILED",
                    "rows_scanned": 0,
                    "rows_sampled": 0,
                    "label_counts": {},
                    "message": f"Preprocessing failed (fallback to other dataset): {exc}",
                }
            )
    else:
        dataset_report.append(
            {
                "name": "CIC-IDS-2018",
                "file_name": cic_path.name,
                "status": "MISSING",
                "rows_scanned": 0,
                "rows_sampled": 0,
                "label_counts": {},
                "message": "CIC-IDS-2018 CSV not found locally.",
            }
        )

    # 2. Try UNSW-NB15
    unsw_path = _unsw_dataset_path()
    if unsw_path and unsw_path.is_file():
        try:
            unsw_x, unsw_y, scanned, counts = _load_unsw_samples(unsw_path, MAX_ROWS_PER_DATASET)
            feature_frames.append(unsw_x)
            label_series_list.append(unsw_y)
            combined_label_counts.update(counts)
            used_datasets.append("UNSW-NB15")
            dataset_report.append(
                {
                    "name": "UNSW-NB15",
                    "file_name": unsw_path.name,
                    "status": "PREPROCESSED",
                    "rows_scanned": scanned,
                    "rows_sampled": len(unsw_x),
                    "label_counts": counts,
                    "message": "Preprocessed and mapped to the shared 11 flow features.",
                }
            )
        except Exception as exc:
            dataset_report.append(
                {
                    "name": "UNSW-NB15",
                    "file_name": unsw_path.name,
                    "status": "FAILED",
                    "rows_scanned": 0,
                    "rows_sampled": 0,
                    "label_counts": {},
                    "message": f"Preprocessing failed (continuing with remaining dataset): {exc}",
                }
            )
    else:
        dataset_report.append(
            {
                "name": "UNSW-NB15",
                "file_name": None,
                "status": "MISSING",
                "rows_scanned": 0,
                "rows_sampled": 0,
                "label_counts": {},
                "message": "UNSW-NB15 CSV not found locally; continued automatically using CIC-IDS-2018.",
            }
        )

    # 3. Try CIC-DDoS dataset (adds real DDoS-labelled flows)
    cic_ddos_path = _cic_ddos_dataset_path()
    if cic_ddos_path and cic_ddos_path.is_file():
        try:
            ddos_x, ddos_y, scanned, counts = _load_cic_ddos_samples(cic_ddos_path, MAX_ROWS_PER_DATASET // 3)
            feature_frames.append(ddos_x)
            label_series_list.append(ddos_y)
            combined_label_counts.update(counts)
            used_datasets.append("CIC-DDoS")
            dataset_report.append(
                {
                    "name": "CIC-DDoS (cic_ddos.csv)",
                    "file_name": cic_ddos_path.name,
                    "status": "PREPROCESSED",
                    "rows_scanned": scanned,
                    "rows_sampled": len(ddos_x),
                    "label_counts": counts,
                    "message": "CIC-DDoS preprocessed — adds real DDoS-labelled flows to training data.",
                }
            )
        except Exception as exc:
            dataset_report.append(
                {
                    "name": "CIC-DDoS (cic_ddos.csv)",
                    "file_name": cic_ddos_path.name,
                    "status": "FAILED",
                    "rows_scanned": 0,
                    "rows_sampled": 0,
                    "label_counts": {},
                    "message": f"CIC-DDoS preprocessing failed (continuing without DDoS data): {exc}",
                }
            )
    else:
        dataset_report.append(
            {
                "name": "CIC-DDoS (cic_ddos.csv)",
                "file_name": None,
                "status": "MISSING",
                "rows_scanned": 0,
                "rows_sampled": 0,
                "label_counts": {},
                "message": "cic_ddos.csv not found under ml/data/raw/. DDoS label coverage will rely on UNSW-NB15 DoS class.",
            }
        )

    if not feature_frames:
        raise ValueError("No dataset could be preprocessed. Provide at least one valid dataset (CIC-IDS-2018, UNSW-NB15, or CIC-DDoS).")

    x_frame = pd.concat(feature_frames, ignore_index=True).replace([np.inf, -np.inf], np.nan)
    y_raw = pd.concat(label_series_list, ignore_index=True).astype(str)

    # Filter out ultra-rare classes with fewer than CV_FOLDS * 2 rows so stratified split + CV never fail
    class_counts = y_raw.value_counts()
    keep_classes = class_counts[class_counts >= CV_FOLDS * 2].index.tolist()
    keep_mask = y_raw.isin(keep_classes)
    x_frame = x_frame.loc[keep_mask].reset_index(drop=True)
    y_raw = y_raw.loc[keep_mask].reset_index(drop=True)

    if len(x_frame) < 100 or len(keep_classes) < 2:
        raise ValueError("Dataset must contain at least 100 usable rows and at least 2 classes with >=10 rows each.")

    medians_series = x_frame.median(numeric_only=True).reindex(FEATURES).fillna(0.0)
    medians = {name: round(float(medians_series[name]), 6) for name in FEATURES}
    x = x_frame.fillna(medians_series).fillna(0.0).to_numpy(dtype="float32")

    encoder = LabelEncoder()
    y = encoder.fit_transform(y_raw)
    class_names = [str(c) for c in encoder.classes_]
    has_ddos_label = any("ddos" in c.lower() for c in class_names)

    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.25, random_state=42, stratify=y
    )

    # Stratified subset for fast 5-fold cross-validation across all 6 algorithms
    if len(x_train) > MAX_CV_ROWS:
        x_cv, _, y_cv, _ = train_test_split(
            x_train, y_train, train_size=MAX_CV_ROWS, random_state=42, stratify=y_train
        )
    else:
        x_cv, y_cv = x_train, y_train
    cv = StratifiedKFold(n_splits=CV_FOLDS, shuffle=True, random_state=42)

    candidates = [
        (
            "Random Forest",
            "RF",
            RandomForestClassifier(
                n_estimators=120,
                max_depth=18,
                min_samples_leaf=2,
                class_weight="balanced_subsample",
                random_state=42,
                n_jobs=-1,
            ),
        ),
        (
            "Decision Tree",
            "DT",
            DecisionTreeClassifier(
                max_depth=18,
                min_samples_leaf=2,
                class_weight="balanced",
                random_state=42,
            ),
        ),
        (
            "K-Nearest Neighbors (KNN)",
            "KNN",
            Pipeline([("scaler", StandardScaler()), ("clf", KNeighborsClassifier(n_neighbors=5, n_jobs=-1))]),
        ),
        (
            "Hist Gradient Boosting",
            "HGB",
            HistGradientBoostingClassifier(max_depth=10, max_iter=120, random_state=42),
        ),
        (
            "Logistic Regression",
            "LR",
            Pipeline(
                [
                    ("scaler", StandardScaler()),
                    ("clf", LogisticRegression(max_iter=500, class_weight="balanced", random_state=42)),
                ]
            ),
        ),
        (
            "Neural Network (MLP)",
            "MLP",
            Pipeline(
                [
                    ("scaler", StandardScaler()),
                    ("clf", MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=35, early_stopping=True, random_state=42)),
                ]
            ),
        ),
    ]

    comparisons: list[dict[str, Any]] = []
    trained_models: dict[str, Any] = {}

    for name, short_name, estimator in candidates:
        t0 = time.perf_counter()
        cv_scores = cross_validate(
            estimator,
            x_cv,
            y_cv,
            cv=cv,
            scoring=("accuracy", "f1_macro", "recall_macro"),
            n_jobs=1,
        )
        estimator.fit(x_train, y_train)
        pred = estimator.predict(x_test)
        elapsed = time.perf_counter() - t0

        acc = float(accuracy_score(y_test, pred))
        prec_m, rec_m, f1_m, _ = precision_recall_fscore_support(y_test, pred, average="macro", zero_division=0)
        prec_w, rec_w, f1_w, _ = precision_recall_fscore_support(y_test, pred, average="weighted", zero_division=0)
        prec_c, rec_c, f1_c, sup_c = precision_recall_fscore_support(
            y_test, pred, labels=list(range(len(class_names))), average=None, zero_division=0
        )
        cm = confusion_matrix(y_test, pred, labels=list(range(len(class_names)))).tolist()

        per_class = [
            {
                "label": class_names[i],
                "precision": round(float(prec_c[i]), 5),
                "recall": round(float(rec_c[i]), 5),
                "f1_score": round(float(f1_c[i]), 5),
                "support": int(sup_c[i]),
            }
            for i in range(len(class_names))
        ]

        trained_models[name] = estimator
        comparisons.append(
            {
                "name": name,
                "short_name": short_name,
                "color": ALGORITHM_COLORS.get(name, "#94a3b8"),
                "accuracy": round(acc, 5),
                "precision": round(float(prec_m), 5),
                "recall": round(float(rec_m), 5),
                "f1_score": round(float(f1_m), 5),
                "weighted_precision": round(float(prec_w), 5),
                "weighted_recall": round(float(rec_w), 5),
                "weighted_f1": round(float(f1_w), 5),
                "cv_folds": CV_FOLDS,
                "cv_accuracy_mean": round(float(cv_scores["test_accuracy"].mean()), 5),
                "cv_accuracy_std": round(float(cv_scores["test_accuracy"].std()), 5),
                "cv_f1_mean": round(float(cv_scores["test_f1_macro"].mean()), 5),
                "cv_recall_mean": round(float(cv_scores["test_recall_macro"].mean()), 5),
                "training_seconds": round(elapsed, 2),
                "confusion_matrix": cm,
                "per_class_metrics": per_class,
                "is_winner": False,
            }
        )

    # Select highest accuracy (tie-break: F1 score, then recall)
    comparisons.sort(key=lambda item: (item["accuracy"], item["f1_score"], item["recall"]), reverse=True)
    winner = comparisons[0]
    winner["is_winner"] = True
    winning_model = trained_models[winner["name"]]

    feature_importances = _extract_feature_importances(winning_model)

    trained_at = datetime.now(timezone.utc).isoformat()
    metadata: dict[str, Any] = {
        "module": "Module 7 - AI Detection",
        "trained_at": trained_at,
        "used_datasets": used_datasets,
        "dataset_report": dataset_report,
        "combined_label_counts": dict(combined_label_counts),
        "sample_rows_used": int(len(x)),
        "train_rows": int(len(x_train)),
        "test_rows": int(len(x_test)),
        "cv_rows": int(len(x_cv)),
        "cv_folds": CV_FOLDS,
        "class_names": class_names,
        "has_ddos_label": has_ddos_label,
        "features": FEATURES,
        "winning_algorithm": winner["name"],
        "winning_metrics": {
            "accuracy": winner["accuracy"],
            "precision": winner["precision"],
            "recall": winner["recall"],
            "f1_score": winner["f1_score"],
            "cv_accuracy_mean": winner["cv_accuracy_mean"],
            "cv_accuracy_std": winner["cv_accuracy_std"],
            "cv_f1_mean": winner["cv_f1_mean"],
            "cv_recall_mean": winner["cv_recall_mean"],
            "confusion_matrix": winner["confusion_matrix"],
            "per_class_metrics": winner["per_class_metrics"],
        },
        "comparisons": comparisons,
        "feature_importances": feature_importances,
        "metric_basis": "Macro-averaged Precision, Recall, and F1-Score alongside overall Accuracy (25% stratified holdout + 5-fold StratifiedKFold CV).",
        "versions": {
            "scikit_learn": sklearn.__version__,
            "numpy": np.__version__,
            "pandas": pd.__version__,
        },
        "storage_format": "HDF5 (.h5)",
        "limitations": [
            (
                f"Used {len(used_datasets)} dataset(s): {', '.join(used_datasets)}."
                if used_datasets
                else "No dataset information available."
            ),
            (
                "Training data includes DDoS-labelled flows for direct ML classification."
                if has_ddos_label
                else "Training data contains no DDoS-labelled rows; DDoS classification uses a clearly labelled behavioral heuristic. Add cic_ddos.csv to ml/data/raw/ and retrain to enable ML DDoS detection."
            ),
            "Model is saved as an HDF5 (.h5) container via h5py because TensorFlow/Keras is not installed in this Python environment.",
            "Holdout and cross-validation scores reflect the sampled dataset extract and should be validated against local captures before production decisions.",
        ],
    }

    artifact_info = _save_h5_artifact(winning_model, metadata, medians, class_names)
    metadata["artifact"] = artifact_info
    metadata["status"] = "TRAINED"
    metadata["datasets"] = get_datasets_status()
    metadata["module4_reuse"] = get_module4_model_status()
    return metadata


def classify_single_flow(features_input: dict[str, Any]) -> dict[str, Any]:
    if not MODEL_H5_PATH.is_file():
        raise ValueError("Module 7 model (.h5) is not trained yet. Train it first as an Administrator.")
    import numpy as np

    model, feature_names, class_names, medians, metadata = _load_h5_model()
    vector = []
    clean_features: dict[str, float] = {}
    for name in feature_names:
        raw_val = features_input.get(name, medians.get(name, 0.0))
        try:
            num = float(raw_val)
            if not np.isfinite(num):
                num = float(medians.get(name, 0.0))
        except (TypeError, ValueError):
            num = float(medians.get(name, 0.0))
        clean_features[name] = round(num, 4)
        vector.append(num)

    matrix = np.asarray([vector], dtype="float32")
    pred_idx = int(model.predict(matrix)[0])
    predicted_label = class_names[pred_idx] if 0 <= pred_idx < len(class_names) else str(pred_idx)
    probabilities: dict[str, float] = {}
    if hasattr(model, "predict_proba"):
        probs = model.predict_proba(matrix)[0]
        probabilities = {cls: round(float(p * 100.0), 2) for cls, p in zip(class_names, probs)}
        confidence = round(float(max(probs) * 100.0), 2)
    else:
        confidence = 100.0

    classification = classify_attack_label(predicted_label)
    ddos_check = _ddos_behavioral_heuristic(clean_features)
    risk_score = (
        round(100.0 - probabilities.get("Benign", 0.0))
        if probabilities
        else (100 if classification["is_risky"] else 0)
    )
    return {
        "model_algorithm": metadata.get("winning_algorithm"),
        "artifact": "module7_ai_detection_model.h5",
        "predicted_class": predicted_label,
        "confidence": confidence,
        "risk_score": int(risk_score),
        "probabilities": probabilities,
        "classification": classification,
        "ddos_behavioral_check": ddos_check,
        "has_ddos_label_in_model": bool(metadata.get("has_ddos_label")),
        "features_used": clean_features,
    }


def _build_behavioral_profiles(classified_flows: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[str, dict[str, Any]] = {}
    tag_counts: Counter[str] = Counter()

    for flow in classified_flows:
        src = flow.get("source_ip") or "UNKNOWN"
        profile = grouped.setdefault(
            src,
            {
                "source_ip": src,
                "flow_count": 0,
                "risky_flows": 0,
                "packet_count": 0,
                "total_bytes": 0,
                "protocols": set(),
                "attack_types": Counter(),
                "max_pkt_rate": 0.0,
                "max_byte_rate": 0.0,
                "max_risk_score": 0,
                "ddos_heuristic_hits": 0,
            },
        )
        feats = flow.get("features") or {}
        profile["flow_count"] += 1
        profile["packet_count"] += int(flow.get("packet_count") or 0)
        profile["total_bytes"] += int(flow.get("total_bytes") or 0)
        profile["protocols"].add(flow.get("protocol") or "UNKNOWN")
        profile["attack_types"][flow.get("attack_type") or "Benign"] += 1
        profile["max_pkt_rate"] = max(profile["max_pkt_rate"], float(feats.get("Flow Pkts/s") or 0.0))
        profile["max_byte_rate"] = max(profile["max_byte_rate"], float(feats.get("Flow Byts/s") or 0.0))
        profile["max_risk_score"] = max(profile["max_risk_score"], int(flow.get("risk_score") or 0))
        if flow.get("is_risky"):
            profile["risky_flows"] += 1
        if (flow.get("ddos_behavioral_check") or {}).get("suspected_ddos_behavior"):
            profile["ddos_heuristic_hits"] += 1

    profiles = []
    for data in grouped.values():
        dominant_type = data["attack_types"].most_common(1)[0][0]
        if data["ddos_heuristic_hits"] > 0:
            tag = "High-Rate Flood Burst"
        elif "brute" in dominant_type.lower() and data["risky_flows"] > 0:
            tag = "Brute-Force Pattern"
        elif data["risky_flows"] > 0:
            tag = "Suspicious Attack Pattern"
        elif data["total_bytes"] >= 5_000_000:
            tag = "High-Volume Transfer"
        elif len(data["protocols"]) >= 3:
            tag = "Multi-Protocol Active"
        elif data["packet_count"] <= 2:
            tag = "Low-Rate Probe"
        else:
            tag = "Normal Activity"
        tag_counts[tag] += 1
        profiles.append(
            {
                "source_ip": data["source_ip"],
                "behavior_tag": tag,
                "flow_count": data["flow_count"],
                "risky_flows": data["risky_flows"],
                "risky_ratio": round(data["risky_flows"] / max(data["flow_count"], 1) * 100.0, 1),
                "packet_count": data["packet_count"],
                "total_bytes": data["total_bytes"],
                "protocols": sorted(data["protocols"]),
                "dominant_class": dominant_type,
                "max_pkt_rate": round(data["max_pkt_rate"], 1),
                "max_byte_rate": round(data["max_byte_rate"], 1),
                "max_risk_score": data["max_risk_score"],
                "ddos_heuristic_hits": data["ddos_heuristic_hits"],
            }
        )

    profiles.sort(key=lambda item: (item["risky_flows"], item["ddos_heuristic_hits"], item["max_risk_score"], item["packet_count"]), reverse=True)
    return {
        "source_count": len(profiles),
        "tag_distribution": [{"tag": k, "count": v} for k, v in tag_counts.most_common()],
        "profiles": profiles[:40],
    }


def build_ai_detection_analysis(db: Session, window_minutes: int = 60) -> dict[str, Any]:
    if window_minutes not in WINDOW_OPTIONS:
        raise ValueError(f"window_minutes must be one of {', '.join(map(str, WINDOW_OPTIONS))}.")

    model_status = get_model_status()
    datasets = model_status.get("datasets") or get_datasets_status()
    module4_status = model_status.get("module4_reuse") or get_module4_model_status()

    # Reuse Module 4 live flow extraction, historical recurrence, and 30-day history
    live_flows, packet_count = _live_feature_rows(db, window_minutes)
    recurrence, observed_days = _historical_recurrence(db)
    daily_history = _daily_network_history(db)

    classified_flows: list[dict[str, Any]] = []
    class_counts: Counter[str] = Counter()
    group_counts: Counter[str] = Counter()
    risky_count = 0
    benign_count = 0
    ddos_ml_count = 0
    ddos_heuristic_count = 0
    other_attack_count = 0

    loaded = None
    if MODEL_H5_PATH.is_file() and model_status.get("status") == "TRAINED":
        try:
            loaded = _load_h5_model()
        except Exception:
            loaded = None

    if loaded and live_flows:
        import numpy as np

        model, feature_names, class_names, medians, _meta = loaded
        matrix = np.asarray([flow["features"] for flow in live_flows], dtype="float32")
        for idx, name in enumerate(feature_names):
            matrix[:, idx] = np.where(np.isfinite(matrix[:, idx]), matrix[:, idx], float(medians.get(name, 0.0)))
        pred_indices = model.predict(matrix)
        proba_matrix = model.predict_proba(matrix) if hasattr(model, "predict_proba") else None
    else:
        pred_indices = []
        proba_matrix = None
        class_names = model_status.get("class_names") or []

    for idx, flow in enumerate(live_flows):
        feat_dict = dict(zip(FEATURES, [round(float(v), 4) for v in flow["features"]]))
        ddos_check = _ddos_behavioral_heuristic(feat_dict)

        if loaded and len(pred_indices):
            p_idx = int(pred_indices[idx])
            pred_label = class_names[p_idx] if 0 <= p_idx < len(class_names) else str(p_idx)
            cls_info = classify_attack_label(pred_label)
            if proba_matrix is not None:
                probs = proba_matrix[idx]
                confidence = round(float(max(probs) * 100.0), 1)
                benign_idx = next((i for i, c in enumerate(class_names) if c.lower() == "benign"), None)
                risk_score = int(round((1.0 - float(probs[benign_idx])) * 100.0)) if benign_idx is not None else (100 if cls_info["is_risky"] else 0)
            else:
                confidence = 100.0
                risk_score = 100 if cls_info["is_risky"] else 0
        else:
            cls_info = {
                "is_risky": False,
                "risk_label": "UNSCORED",
                "attack_type": "Unscored",
                "attack_group": "Model Not Trained",
                "ddos_or_other": "Unscored",
            }
            confidence = None
            risk_score = None

        if cls_info["risk_label"] == "RISKY":
            risky_count += 1
        elif cls_info["risk_label"] == "BENIGN":
            benign_count += 1
        if cls_info["ddos_or_other"] == "DDoS":
            ddos_ml_count += 1
        elif cls_info["ddos_or_other"] == "Other Attack":
            other_attack_count += 1
        if ddos_check["suspected_ddos_behavior"]:
            ddos_heuristic_count += 1
        class_counts[cls_info["attack_type"]] += 1
        group_counts[cls_info["attack_group"]] += 1

        direct_key = (
            flow["source_ip"], flow["destination_ip"],
            flow["source_port"], flow["destination_port"], flow["protocol"],
        )
        active_days = recurrence.get(direct_key, (0, 0))[0]
        repeat_prob = round(min(100.0, active_days / observed_days * 100.0), 1) if observed_days >= 3 else None

        classified_flows.append(
            {
                "source_ip": flow["source_ip"],
                "destination_ip": flow["destination_ip"],
                "source_port": flow["source_port"],
                "destination_port": flow["destination_port"],
                "protocol": flow["protocol"],
                "packet_count": flow["packet_count"],
                "total_bytes": flow["total_bytes"],
                "is_risky": cls_info["is_risky"],
                "risk_label": cls_info["risk_label"],
                "attack_type": cls_info["attack_type"],
                "attack_group": cls_info["attack_group"],
                "ddos_or_other": cls_info["ddos_or_other"],
                "confidence": confidence,
                "risk_score": risk_score,
                "repeat_probability": repeat_prob,
                "ddos_behavioral_check": ddos_check,
                "first_seen": flow["first_seen"],
                "last_seen": flow["last_seen"],
                "features": feat_dict,
            }
        )

    classified_flows.sort(
        key=lambda item: (1 if item["is_risky"] else 0, item["risk_score"] or -1, item["packet_count"]),
        reverse=True,
    )

    behavioral = _build_behavioral_profiles(classified_flows)

    # Reuse Module 3 anomaly summary safely
    anomaly_summary = {}
    try:
        anomaly_data = build_anomaly_analysis(db, window_minutes)
        anomaly_summary = anomaly_data.get("summary") or {}
    except Exception:
        anomaly_summary = {}

    # Module 5 alerts & Module 7 audit logs for workflow visibility
    total_alerts = int(db.scalar(select(func.count(SecurityAlert.id))) or 0)
    high_alerts = int(db.scalar(select(func.count(SecurityAlert.id)).where(SecurityAlert.priority == "HIGH")) or 0)
    recent_training_logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.action.in_(("AI_DETECTION_MODEL_TRAINED", "INTRUSION_PREDICTION_MODEL_TRAINED")))
        .order_by(AuditLog.timestamp.desc())
        .limit(8)
    ).all()

    training_history = [
        {
            "id": log.id,
            "action": log.action,
            "target_id": log.target_id,
            "status": log.status,
            "details": log.details or {},
            "created_at": log.timestamp,
        }
        for log in recent_training_logs
    ]

    ready_count = sum(1 for d in datasets if d.get("ready"))
    workflow_steps = [
        {
            "step": 1,
            "name": "Dual-Dataset Preprocessing",
            "module": "Module 7",
            "status": "READY" if ready_count >= 1 else "PENDING",
            "detail": f"{ready_count} of 2 datasets ready locally ({', '.join(d['name'] for d in datasets if d.get('ready')) or 'none'}).",
        },
        {
            "step": 2,
            "name": "Multi-Algorithm Benchmark & 5-Fold CV",
            "module": "Module 7",
            "status": "COMPLETED" if model_status.get("status") == "TRAINED" else "PENDING",
            "detail": (
                f"Compared {len(model_status.get('comparisons') or [])} algorithms using 5-fold stratified CV + 25% holdout."
                if model_status.get("status") == "TRAINED"
                else "Run training to benchmark KNN, Decision Tree, Random Forest, HGB, Logistic Regression, and MLP."
            ),
        },
        {
            "step": 3,
            "name": "Best Model Saved (.h5)",
            "module": "Module 7",
            "status": "SAVED" if MODEL_H5_PATH.is_file() else "PENDING",
            "detail": (
                f"{model_status.get('winning_algorithm')} saved as module7_ai_detection_model.h5."
                if MODEL_H5_PATH.is_file() and model_status.get("winning_algorithm")
                else "Winning highest-accuracy model will be saved as HDF5 (.h5)."
            ),
        },
        {
            "step": 4,
            "name": "Attack Classification & Behavior Analysis",
            "module": "Module 7 + Module 3",
            "status": "ACTIVE" if live_flows else "WAITING_DATA",
            "detail": f"{len(classified_flows)} live flow(s) classified · {behavioral['source_count']} source profile(s) analyzed.",
        },
        {
            "step": 5,
            "name": "Module 4 Reuse & Module 5 Alert Feed",
            "module": "Module 4 + Module 5",
            "status": "ACTIVE" if module4_status.get("status") == "TRAINED" else "PARTIAL",
            "detail": f"Module 4 status: {module4_status.get('status')} · {total_alerts} persisted alert(s) ({high_alerts} high priority).",
        },
    ]

    return {
        "generated_at": datetime.now(timezone.utc),
        "window_minutes": window_minutes,
        "packets_analyzed": packet_count,
        "flows_analyzed": len(classified_flows),
        "datasets_status": datasets,
        "model_status": model_status,
        "module4_reuse": module4_status,
        "classification_summary": {
            "risky_flows": risky_count,
            "benign_flows": benign_count,
            "ddos_ml_flows": ddos_ml_count,
            "ddos_heuristic_flows": ddos_heuristic_count,
            "other_attack_flows": other_attack_count,
            "has_ddos_label_in_model": bool(model_status.get("has_ddos_label")),
            "by_attack_type": [{"label": k, "count": v} for k, v in class_counts.most_common()],
            "by_attack_group": [{"label": k, "count": v} for k, v in group_counts.most_common()],
        },
        "classified_flows": classified_flows[:200],
        "behavioral_analysis": {
            **behavioral,
            "feature_importances": model_status.get("feature_importances") or [],
            "module3_anomaly_summary": anomaly_summary,
        },
        "workflow": {
            "steps": workflow_steps,
            "daily_history": daily_history,
            "alerts_total": total_alerts,
            "alerts_high": high_alerts,
            "training_history": training_history,
        },
    }
