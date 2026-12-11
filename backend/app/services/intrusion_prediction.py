"""Dataset training and live flow scoring for Module 4."""

from __future__ import annotations

import csv
import math
import os
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from dotenv import dotenv_values

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.network_models import NetworkPacket


REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_DATASET = REPO_ROOT / "ml" / "data" / "raw" / "extracted" / "cic.csv"
MODEL_PATH = REPO_ROOT / "ml" / "artifacts" / "module4_intrusion_model.joblib"
FEATURES = [
    "Dst Port",
    "Protocol",
    "Flow Duration",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "Flow Pkts/s",
    "Flow Byts/s",
    "Pkt Len Mean",
    "Pkt Len Std",
]
LABEL_COLUMN = "Label"
MAX_TRAINING_ROWS = 240_000
CHUNK_SIZE = 50_000
MAX_LIVE_PACKETS = 250_000
WINDOW_OPTIONS = (15, 30, 60, 120)
FORECAST_LOOKBACK_DAYS = 30


def _dataset_path() -> Path:
    configured = os.getenv("INTRUSION_DATASET_PATH") or dotenv_values(
        REPO_ROOT / "backend" / ".env"
    ).get("INTRUSION_DATASET_PATH")
    if not configured:
        return DEFAULT_DATASET
    candidate = Path(configured).expanduser()
    if not candidate.is_absolute():
        candidate = REPO_ROOT / candidate
    return candidate.resolve()


def _load_joblib():
    try:
        import joblib
    except ImportError:
        return None
    return joblib


def get_dataset_status() -> dict:
    path = _dataset_path()
    result = {
        "available": path.is_file(),
        "dataset_name": path.name,
        "size_bytes": path.stat().st_size if path.is_file() else 0,
        "required_columns": FEATURES + [LABEL_COLUMN],
        "columns": [],
        "missing_columns": FEATURES + [LABEL_COLUMN],
        "ready_for_training": False,
        "format": "CSV",
    }
    if not path.is_file():
        result["message"] = "Place the validated CSV at the configured dataset path."
        return result

    try:
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.reader(stream)
            columns = [item.strip() for item in next(reader)]
        missing = sorted(set(FEATURES + [LABEL_COLUMN]) - set(columns))
        result.update(
            columns=columns,
            missing_columns=missing,
            ready_for_training=not missing,
            message=(
                "Dataset columns match the live-flow feature contract."
                if not missing
                else "The dataset is missing columns required by live inference."
            ),
        )
    except (OSError, UnicodeError, StopIteration, csv.Error) as exc:
        result["message"] = f"Could not read the dataset header: {exc}"
    return result


def get_model_status() -> dict:
    joblib = _load_joblib()
    if joblib is None:
        return {
            "status": "DEPENDENCIES_MISSING",
            "trained_at": None,
            "metrics": None,
            "message": "Install the backend ML requirements before training or scoring.",
        }
    if not MODEL_PATH.is_file():
        dataset = get_dataset_status()
        return {
            "status": "READY_TO_TRAIN" if dataset["ready_for_training"] else "DATASET_UNAVAILABLE",
            "trained_at": None,
            "metrics": None,
            "message": dataset["message"],
        }
    try:
        artifact = joblib.load(MODEL_PATH)
        metadata = dict(artifact.get("metadata") or {})
        metadata["status"] = "TRAINED"
        metadata["artifact_available"] = True
        return metadata
    except Exception:
        return {
            "status": "MODEL_ARTIFACT_ERROR",
            "trained_at": None,
            "metrics": None,
            "message": "The saved model could not be loaded. Train a new model.",
        }


def train_model() -> dict:
    dataset = get_dataset_status()
    if not dataset["available"]:
        raise ValueError(dataset["message"])
    if not dataset["ready_for_training"]:
        raise ValueError(dataset["message"])

    try:
        import joblib
        import numpy as np
        import pandas as pd
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
        from sklearn.model_selection import train_test_split
        import sklearn
        import scipy
    except ImportError as exc:
        raise RuntimeError(
            "ML dependencies are missing. Run pip install -r requirements.txt in the backend environment."
        ) from exc

    path = _dataset_path()
    sampled_features = []
    sampled_labels = []
    label_counts: dict[str, int] = defaultdict(int)
    rows_scanned = 0
    sample_number = 0
    dates_observed = set()
    pre_2000_timestamp_rows = 0
    invalid_timestamp_rows = 0
    load_columns = FEATURES + [LABEL_COLUMN]
    has_timestamp = "Timestamp" in dataset["columns"]
    if has_timestamp:
        load_columns.append("Timestamp")

    try:
        chunks = pd.read_csv(
            path,
            usecols=load_columns,
            chunksize=CHUNK_SIZE,
            encoding="utf-8-sig",
            low_memory=False,
        )
        for chunk_index, chunk in enumerate(chunks):
            chunk.columns = [str(column).strip() for column in chunk.columns]
            labels = chunk[LABEL_COLUMN].astype("string").str.strip().str.upper()
            if has_timestamp:
                parsed_times = pd.to_datetime(
                    chunk["Timestamp"],
                    format="%d/%m/%Y %H:%M:%S",
                    errors="coerce",
                )
                invalid_timestamp_rows += int(parsed_times.isna().sum())
                pre_2000_timestamp_rows += int((parsed_times.notna() & parsed_times.dt.year.lt(2000)).sum())
                dates_observed.update(parsed_times.dropna().dt.strftime("%Y-%m-%d").unique().tolist())
            valid_label = labels.notna() & labels.ne("")
            labels = labels[valid_label]
            feature_frame = chunk.loc[valid_label, FEATURES].copy()
            rows_scanned += len(labels)
            for label, count in labels.value_counts().items():
                label_counts[str(label)] += int(count)

            targets = labels.ne("BENIGN").astype("int8")
            for column in FEATURES:
                feature_frame[column] = pd.to_numeric(feature_frame[column], errors="coerce")
            feature_frame = feature_frame.replace([np.inf, -np.inf], np.nan)
            usable = feature_frame.notna().any(axis=1)
            feature_frame = feature_frame.loc[usable]
            targets = targets.loc[usable]
            if not len(feature_frame):
                continue

            remaining = MAX_TRAINING_ROWS - sample_number
            if remaining <= 0:
                continue
            sample_size = min(12_000, remaining, len(feature_frame))
            sampled = feature_frame.sample(n=sample_size, random_state=42 + chunk_index)
            sampled_features.append(sampled)
            sampled_labels.append(targets.loc[sampled.index])
            sample_number += sample_size
    except Exception as exc:
        raise ValueError(f"Could not preprocess the dataset: {exc}") from exc

    if sample_number < 100:
        raise ValueError("The dataset must contain at least 100 usable rows and both Benign and Attack labels.")
    sampled_target_values = np.concatenate(sampled_labels)
    if len(set(sampled_target_values.tolist())) < 2:
        raise ValueError("The dataset must contain at least 100 usable rows and both Benign and Attack labels.")

    x_frame = pd.concat(sampled_features, ignore_index=True)
    y = pd.concat(sampled_labels, ignore_index=True).to_numpy(dtype="int8")
    x_frame = x_frame.replace([np.inf, -np.inf], np.nan)
    medians = x_frame.median(numeric_only=True).reindex(FEATURES).fillna(0.0)
    x = x_frame.fillna(medians).fillna(0.0).to_numpy(dtype="float32")

    try:
        x_train, x_test, y_train, y_test = train_test_split(
            x,
            y,
            test_size=0.25,
            random_state=42,
            stratify=y,
        )
    except ValueError as exc:
        raise ValueError(f"Could not create a stratified evaluation split: {exc}") from exc

    model = RandomForestClassifier(
        n_estimators=140,
        max_depth=20,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(x_train, y_train)
    predicted = model.predict(x_test)
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_test, predicted, labels=[1], average="binary", zero_division=0
    )
    matrix = confusion_matrix(y_test, predicted, labels=[0, 1])
    benign_correct = int(matrix[0][0])
    false_positives = int(matrix[0][1])
    false_negative = int(matrix[1][0])
    true_positive = int(matrix[1][1])
    benign_total = benign_correct + false_positives
    attack_total = false_negative + true_positive
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, predicted)), 6),
        "precision_attack": round(float(precision), 6),
        "recall_attack": round(float(recall), 6),
        "f1_attack": round(float(f1), 6),
        "false_positive_rate": round(false_positives / benign_total, 6) if benign_total else 0.0,
        "confusion_matrix": {
            "labels": ["Benign", "Attack"],
            "true_benign": benign_correct,
            "false_attack_alarm": false_positives,
            "missed_attack": false_negative,
            "detected_attack": true_positive,
        },
    }
    trained_at = datetime.now(timezone.utc).isoformat()
    metadata = {
        "status": "TRAINED",
        "trained_at": trained_at,
        "dataset_name": path.name,
        "dataset_rows_scanned": rows_scanned,
        "sample_rows_used": int(len(y)),
        "training_rows": int(len(y_train)),
        "evaluation_rows": int(len(y_test)),
        "label_counts": dict(sorted(label_counts.items())),
        "attack_labels": [label for label in sorted(label_counts) if label != "BENIGN"],
        "features": FEATURES,
        "preprocessing": [
            "Trim label text and map Benign to 0; all non-empty attack labels to 1.",
            "Convert shared live-flow features to numeric values.",
            "Replace infinite values with missing values and fill missing values with training medians.",
            "Sample rows across CSV chunks, then use a stratified 75/25 train/evaluation split.",
        ],
        "metrics": metrics,
        "timestamp_quality": {
            "column_present": has_timestamp,
            "distinct_parseable_dates": len(dates_observed),
            "pre_2000_rows": pre_2000_timestamp_rows,
            "unparsed_rows": invalid_timestamp_rows,
        },
        "evaluation_note": (
            "Metrics describe a stratified random holdout from this dataset extract. The file has no source IP field "
            f"and includes {pre_2000_timestamp_rows} pre-2000 timestamp rows across {len(dates_observed)} parseable date(s), "
            "so this split cannot test unseen hosts or future days. These are not production accuracy; validate with "
            "representative local traffic before operational use."
        ),
        "algorithm": "Random Forest (class-weighted binary classifier)",
        "target": "Benign versus Attack",
        "software_versions": {
            "scikit_learn": sklearn.__version__,
            "scipy": scipy.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
            "joblib": joblib.__version__,
        },
    }
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {"model": model, "medians": medians.to_dict(), "features": FEATURES, "metadata": metadata},
        MODEL_PATH,
        compress=3,
    )
    return metadata


def _transport_code(protocol_stack: str | None, protocol: str | None) -> int:
    stack = (protocol_stack or "").lower()
    label = (protocol or "").upper()
    if "tcp" in stack or label == "TCP":
        return 6
    if "udp" in stack or label == "UDP":
        return 17
    if "icmpv6" in stack or label == "ICMPV6":
        return 58
    if "icmp" in stack or label == "ICMP":
        return 1
    if "arp" in stack or label == "ARP":
        return 0
    return 0


def _endpoint(ip: str | None, port: int | None) -> tuple[str, int]:
    return (ip or "UNKNOWN", int(port or 0))


def _live_feature_rows(db: Session, window_minutes: int) -> tuple[list[dict], int]:
    now = datetime.now(timezone.utc)
    start = now - timedelta(minutes=window_minutes)
    rows = db.execute(
        select(
            NetworkPacket.captured_at,
            NetworkPacket.source_ip,
            NetworkPacket.destination_ip,
            NetworkPacket.protocol,
            NetworkPacket.protocol_stack,
            NetworkPacket.source_port,
            NetworkPacket.destination_port,
            NetworkPacket.packet_length,
            NetworkPacket.capture_id,
        )
        .where(NetworkPacket.captured_at >= start)
        .order_by(NetworkPacket.captured_at.asc())
        .limit(MAX_LIVE_PACKETS)
    ).all()

    flows: dict[tuple, dict] = {}
    for row in rows:
        source = _endpoint(row.source_ip, row.source_port)
        destination = _endpoint(row.destination_ip, row.destination_port)
        if source == ("UNKNOWN", 0) or destination == ("UNKNOWN", 0):
            continue
        code = _transport_code(row.protocol_stack, row.protocol)
        pair = tuple(sorted((source, destination)))
        key = (pair, code)
        state = flows.get(key)
        length = max(int(row.packet_length or 0), 0)
        if state is None:
            state = {
                "source_ip": row.source_ip,
                "destination_ip": row.destination_ip,
                "source_port": int(row.source_port or 0),
                "destination_port": int(row.destination_port or 0),
                "protocol": row.protocol or "UNKNOWN",
                "protocol_code": code,
                "first_seen": row.captured_at,
                "last_seen": row.captured_at,
                "forward_source": source,
                "forward_destination": destination,
                "forward_packets": 0,
                "backward_packets": 0,
                "forward_bytes": 0,
                "backward_bytes": 0,
                "packet_count": 0,
                "byte_count": 0,
                "length_sum": 0.0,
                "length_square_sum": 0.0,
                "length_min": length,
                "length_max": length,
                "capture_ids": set(),
            }
            flows[key] = state
        if source == state["forward_source"] and destination == state["forward_destination"]:
            state["forward_packets"] += 1
            state["forward_bytes"] += length
        else:
            state["backward_packets"] += 1
            state["backward_bytes"] += length
        state["last_seen"] = row.captured_at
        state["packet_count"] += 1
        state["byte_count"] += length
        state["length_sum"] += length
        state["length_square_sum"] += length * length
        state["length_min"] = min(state["length_min"], length)
        state["length_max"] = max(state["length_max"], length)
        state["capture_ids"].add(row.capture_id)

    feature_rows = []
    for state in flows.values():
        observed_duration_seconds = max((state["last_seen"] - state["first_seen"]).total_seconds(), 0.0)
        rate_duration_seconds = max(observed_duration_seconds, 0.001)
        count = max(state["packet_count"], 1)
        mean = state["length_sum"] / count
        variance = max(state["length_square_sum"] / count - mean * mean, 0.0)
        feature_rows.append({
            "source_ip": state["source_ip"],
            "destination_ip": state["destination_ip"],
            "source_port": state["source_port"],
            "destination_port": state["destination_port"],
            "protocol": state["protocol"],
            "protocol_code": state["protocol_code"],
            "packet_count": state["packet_count"],
            "total_bytes": state["byte_count"],
            "capture_count": len(state["capture_ids"]),
            "first_seen": state["first_seen"],
            "last_seen": state["last_seen"],
            "features": [
                state["destination_port"],
                state["protocol_code"],
                observed_duration_seconds * 1_000_000,
                state["forward_packets"],
                state["backward_packets"],
                state["forward_bytes"],
                state["backward_bytes"],
                state["packet_count"] / rate_duration_seconds,
                state["byte_count"] / rate_duration_seconds,
                mean,
                math.sqrt(variance),
            ],
        })
    return feature_rows, len(rows)


def _historical_recurrence(db: Session) -> tuple[dict, int]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=FORECAST_LOOKBACK_DAYS)
    day_bucket = func.date_trunc("day", NetworkPacket.captured_at)
    rows = db.execute(
        select(
            NetworkPacket.source_ip,
            NetworkPacket.destination_ip,
            NetworkPacket.protocol,
            NetworkPacket.source_port,
            NetworkPacket.destination_port,
            func.count(func.distinct(day_bucket)).label("active_days"),
            func.count(func.distinct(NetworkPacket.capture_id)).label("capture_sessions"),
        )
        .where(NetworkPacket.captured_at >= cutoff)
        .group_by(
            NetworkPacket.source_ip,
            NetworkPacket.destination_ip,
            NetworkPacket.protocol,
            NetworkPacket.source_port,
            NetworkPacket.destination_port,
        )
        .limit(50_000)
    ).all()
    stats = {}
    for row in rows:
        key = (
            row.source_ip,
            row.destination_ip,
            int(row.source_port or 0),
            int(row.destination_port or 0),
            row.protocol or "UNKNOWN",
        )
        stats[key] = (int(row.active_days or 0), int(row.capture_sessions or 0))
    observed_days = db.scalar(
        select(func.count(func.distinct(day_bucket))).where(NetworkPacket.captured_at >= cutoff)
    ) or 0
    return stats, max(int(observed_days), 1)


def _daily_network_history(db: Session) -> dict:
    cutoff = datetime.now(timezone.utc) - timedelta(days=FORECAST_LOOKBACK_DAYS)
    day_bucket = func.date_trunc("day", NetworkPacket.captured_at)
    rows = db.execute(
        select(
            day_bucket.label("day"),
            func.count(NetworkPacket.id).label("packet_count"),
            func.count(func.distinct(NetworkPacket.source_ip)).label("unique_sources"),
        )
        .where(NetworkPacket.captured_at >= cutoff)
        .group_by(day_bucket)
        .order_by(day_bucket.asc())
    ).all()
    points = [
        {
            "day": row.day.isoformat(),
            "packet_count": int(row.packet_count or 0),
            "unique_sources": int(row.unique_sources or 0),
        }
        for row in rows
    ]
    recent = [point["packet_count"] for point in points[-3:]]
    estimate = round(sum(recent) / len(recent)) if len(recent) >= 3 else None
    return {
        "lookback_days": FORECAST_LOOKBACK_DAYS,
        "observed_days": len(points),
        "points": points,
        "next_active_day_packet_estimate": estimate,
        "estimate_method": "Mean packet count across the last three observed network days; shown when three days exist.",
    }


def build_prediction_analysis(db: Session, window_minutes: int) -> dict:
    if window_minutes not in WINDOW_OPTIONS:
        raise ValueError(f"window_minutes must be one of {', '.join(map(str, WINDOW_OPTIONS))}.")

    live_flows, packet_count = _live_feature_rows(db, window_minutes)
    recurrence, observed_days = _historical_recurrence(db)
    daily_history = _daily_network_history(db)
    status = get_model_status()
    predictions = []
    joblib = _load_joblib()
    artifact = None
    if joblib and MODEL_PATH.is_file():
        try:
            artifact = joblib.load(MODEL_PATH)
        except Exception:
            artifact = None

    if artifact:
        try:
            import numpy as np

            matrix = np.asarray([flow["features"] for flow in live_flows], dtype="float32")
            medians = artifact.get("medians", {})
            for index, name in enumerate(FEATURES):
                matrix[:, index] = np.where(np.isfinite(matrix[:, index]), matrix[:, index], float(medians.get(name, 0.0)))
            probabilities = artifact["model"].predict_proba(matrix)[:, 1] if len(matrix) else []
        except Exception:
            probabilities = []
            status = {
                "status": "MODEL_ARTIFACT_ERROR",
                "trained_at": status.get("trained_at"),
                "metrics": status.get("metrics"),
                "message": "The saved model could not score live traffic; retrain it before using predictions.",
            }
    else:
        probabilities = []

    for index, flow in enumerate(live_flows):
        direct_key = (
            flow["source_ip"],
            flow["destination_ip"],
            flow["source_port"],
            flow["destination_port"],
            flow["protocol"],
        )
        reverse_key = (
            flow["destination_ip"],
            flow["source_ip"],
            flow["destination_port"],
            flow["source_port"],
            flow["protocol"],
        )
        matching = [recurrence[key] for key in (direct_key, reverse_key) if key in recurrence]
        active_days = max((item[0] for item in matching), default=0)
        capture_sessions = max((item[1] for item in matching), default=0)
        repeat_probability = (
            round(min(100.0, active_days / observed_days * 100.0), 1)
            if observed_days >= 3
            else None
        )
        raw_attack_probability = float(probabilities[index]) if len(probabilities) else None
        attack_probability = round(raw_attack_probability * 100.0, 1) if raw_attack_probability is not None else None
        risk_score = int(round(raw_attack_probability * 100.0)) if raw_attack_probability is not None else None
        likelihood = (
            "HIGH" if risk_score is not None and risk_score >= 70
            else "MEDIUM" if risk_score is not None and risk_score >= 40
            else "LOW" if risk_score is not None
            else "NOT SCORED"
        )
        predictions.append({
            "source_ip": flow["source_ip"],
            "destination_ip": flow["destination_ip"],
            "source_port": flow["source_port"],
            "destination_port": flow["destination_port"],
            "protocol": flow["protocol"],
            "protocol_code": flow["protocol_code"],
            "packet_count": flow["packet_count"],
            "total_bytes": flow["total_bytes"],
            "attack_probability": attack_probability,
            "risk_score": risk_score,
            "likelihood": likelihood,
            "risk_band": "CRITICAL REVIEW" if risk_score is not None and risk_score >= 95 else likelihood,
            "repeat_probability": repeat_probability,
            "repeat_active_days": active_days,
            "repeat_capture_sessions": capture_sessions,
            "observed_days_in_lookback": observed_days,
            "high_risk_warning": risk_score is not None and risk_score >= 95,
            "first_seen": flow["first_seen"],
            "last_seen": flow["last_seen"],
            "features": dict(zip(FEATURES, [round(float(value), 4) for value in flow["features"]])),
        })
    predictions.sort(
        key=lambda item: (item["risk_score"] or -1, item["repeat_probability"] or -1),
        reverse=True,
    )
    risk_distribution = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL_REVIEW": 0}
    probability_distribution = [0] * 10
    for item in predictions:
        score = item["risk_score"]
        if score is None:
            continue
        if score >= 95:
            risk_distribution["CRITICAL_REVIEW"] += 1
        elif score >= 70:
            risk_distribution["HIGH"] += 1
        elif score >= 40:
            risk_distribution["MEDIUM"] += 1
        else:
            risk_distribution["LOW"] += 1
        probability_distribution[min(int(score // 10), 9)] += 1

    recurrent_patterns = []
    for key, (active_days, sessions) in recurrence.items():
        if active_days < 2 or not key[0] or not key[1]:
            continue
        recurrent_patterns.append({
            "source_ip": key[0],
            "destination_ip": key[1],
            "source_port": key[2],
            "destination_port": key[3],
            "protocol": key[4],
            "active_days": active_days,
            "capture_sessions": sessions,
            "repeat_probability": (
                round(min(100.0, active_days / observed_days * 100.0), 1)
                if observed_days >= 3
                else None
            ),
        })
    recurrent_patterns.sort(
        key=lambda item: (item["active_days"], item["capture_sessions"]),
        reverse=True,
    )
    return {
        "generated_at": datetime.now(timezone.utc),
        "window_minutes": window_minutes,
        "packets_analyzed": packet_count,
        "packet_limit_reached": packet_count >= MAX_LIVE_PACKETS,
        "flows_analyzed": len(live_flows),
        "scored_flows": sum(1 for item in predictions if item["risk_score"] is not None),
        "model_status": status,
        "dataset_status": get_dataset_status(),
        "prediction_formula": "risk_score = round(attack_probability × 100)",
        "repeat_formula": "repeat_probability = repeat_active_days / observed_network_days × 100 (shown after at least 3 observed network days)",
        "repeat_minimum_observed_days": 3,
        "likelihood_bands": {"LOW": "0-39", "MEDIUM": "40-69", "HIGH": "70-100", "CRITICAL_REVIEW": "95-100"},
        "risk_distribution": risk_distribution,
        "probability_distribution": [
            {"range": "90-100%" if index == 9 else f"{index * 10}-{index * 10 + 9}%", "count": count}
            for index, count in enumerate(probability_distribution)
        ],
        "daily_history": daily_history,
        "recurrent_patterns": recurrent_patterns[:30],
        "predictions": predictions[:200],
        "limitations": [
            "Predictions use only flow fields available from the packet metadata collector.",
            "Attack probability is trained on the labels represented in the selected dataset extract.",
            "Repeat probability is a historical frequency among days with captured traffic, not a calibrated guarantee.",
            "A high score is a review signal and does not confirm an intrusion.",
        ],
    }
