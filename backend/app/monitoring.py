import csv
import json
import math
import os
import random
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from threading import Lock
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field
from sklearn.feature_extraction import FeatureHasher
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sqlalchemy.orm import Session

from .dashboard import templates
from .database import get_db
from .models import AlertIncident, AuditLog, IncidentNotification, Role, SuspiciousReport, User, utcnow
from .permissions import ADMIN, ANALYST, LEAD, ROLE_LABELS, nav_for, primary_role
from .security import get_current_user

router = APIRouter()
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATASET_PATH = PROJECT_ROOT / "cic.csv"
if not DEFAULT_DATASET_PATH.is_file() and (PROJECT_ROOT.parent / "cic.csv").is_file():
    DEFAULT_DATASET_PATH = PROJECT_ROOT.parent / "cic.csv"
DATASET_PATH = Path(os.environ.get("CIC_DATASET_PATH", str(DEFAULT_DATASET_PATH)))
SAMPLE_LIMIT = 50_000
DISPLAY_LIMIT = 200
SGD_BATCH_SIZE = 8_192
SGD_HOLDOUT_MODULUS = 20
DISPLAY_FIELDS = (
    "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Tot Fwd Pkts",
    "Tot Bwd Pkts", "Flow Byts/s", "Flow Pkts/s", "Label",
    "TotLen Fwd Pkts", "TotLen Bwd Pkts",
)
SGD_NUMERIC_FIELDS = (
    "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts",
    "TotLen Fwd Pkts", "TotLen Bwd Pkts", "Flow Byts/s", "Flow Pkts/s",
)


class FlowScoreIn(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    protocol: int = Field(ge=0, le=255)
    dst_port: int = Field(ge=0, le=65535)
    flow_duration: float = Field(ge=0)
    tot_fwd_pkts: float = Field(ge=0)
    tot_bwd_pkts: float = Field(ge=0)
    tot_len_fwd_pkts: float = Field(ge=0)
    tot_len_bwd_pkts: float = Field(ge=0)
    flow_byts_s: float = Field(ge=0)
    flow_pkts_s: float = Field(ge=0)

# Risk classification for attack labels
RISK_MAP: dict[str, str] = {
    "ddos": "dangerous",
    "dos": "dangerous",
    "brute force": "dangerous",
    "sql injection": "dangerous",
    "infilteration": "dangerous",
    "web attack": "dangerous",
    "botnet": "dangerous",
    "heartbleed": "dangerous",
    "portscan": "moderate",
    "ftp-patator": "moderate",
    "ssh-patator": "moderate",
    "infiltration": "dangerous",
}

# Synthetic IP pool used for demo (CIC-IDS 2018 CSV has no Src/Dst IP columns)
_INTERNAL_IPS = [f"192.168.1.{i}" for i in range(1, 21)]
_EXTERNAL_IPS = [
    "203.0.113.1", "198.51.100.4", "185.220.101.9", "91.108.4.1",
    "31.13.72.36", "172.217.0.1", "104.26.11.56", "13.107.21.200",
    "52.84.219.1", "23.203.6.141", "77.88.55.60", "8.8.8.8",
    "1.1.1.1", "208.67.222.222", "142.250.64.78", "151.101.1.69",
    "104.21.37.102", "172.64.155.209", "13.249.68.14", "54.230.0.1",
]
_ALL_IPS = _INTERNAL_IPS + _EXTERNAL_IPS
_PROTOCOL_NAMES = {0: "HOPOPT", 6: "TCP", 17: "UDP", 1: "ICMP", 2: "IGMP"}
_FULL_DATASET_SUMMARY_LOCK = Lock()
_SGD_MODEL_LOCK = Lock()

_rng = random.Random(42)


def _synthetic_ips(n: int) -> tuple[list[str], list[str]]:
    """Generate reproducible synthetic src/dst IPs for demo purposes."""
    _rng.seed(42)
    srcs = [_rng.choice(_ALL_IPS) for _ in range(n)]
    _rng.seed(99)
    dsts = [_rng.choice(_ALL_IPS) for _ in range(n)]
    return srcs, dsts


@lru_cache(maxsize=1)
def _synthetic_ip_counts(n: int) -> tuple[Counter[str], Counter[str]]:
    src_rng = random.Random(42)
    dst_rng = random.Random(99)
    return (
        Counter(src_rng.choice(_ALL_IPS) for _ in range(n)),
        Counter(dst_rng.choice(_ALL_IPS) for _ in range(n)),
    )


def _role_names(user: User) -> set[str]:
    return {role.role_name for role in user.roles}


def _page_context(user: User, active: str, **values):
    roles = _role_names(user)
    return {
        "user": user,
        "role_label": ROLE_LABELS.get(primary_role(roles), "No role assigned"),
        "nav": nav_for(roles),
        "active": active,
        **values,
    }


@lru_cache(maxsize=1)
def _read_dataset_sample() -> tuple[list[dict[str, str]], dict[str, int], int]:
    if not DATASET_PATH.is_file():
        raise HTTPException(status_code=503, detail=f"CIC-IDS dataset not found: {DATASET_PATH}")
    rows: list[dict[str, str]] = []
    labels: Counter[str] = Counter()
    try:
        with DATASET_PATH.open(newline="", encoding="utf-8-sig", errors="replace") as source:
            reader = csv.DictReader(source)
            if not reader.fieldnames or "Label" not in reader.fieldnames:
                raise HTTPException(status_code=503, detail="CIC-IDS CSV is missing its Label column")
            for index, row in enumerate(reader):
                if index >= SAMPLE_LIMIT:
                    break
                label = (row.get("Label") or "").strip() or "Unknown"
                labels[label] += 1
                rows.append({f: (row.get(f) or "").strip() for f in DISPLAY_FIELDS})
    except (OSError, csv.Error) as exc:
        raise HTTPException(status_code=503, detail=f"Could not read CIC-IDS dataset: {exc}") from exc
    return rows, dict(labels), len(rows)


def _require_monitoring_access(user: User) -> None:
    if not _role_names(user) & {ADMIN, LEAD, ANALYST}:
        raise HTTPException(status_code=403, detail="Monitoring access required")


def _require_lead_or_admin(user: User) -> None:
    if not _role_names(user) & {ADMIN, LEAD}:
        raise HTTPException(status_code=403, detail="Team Lead or Admin access required")


def _matching_rows(rows: list[dict[str, str]], label: str, search: str) -> list[dict[str, str]]:
    wanted_label = label.strip().casefold()
    query = search.strip().casefold()
    matched = (
        row for row in rows
        if (not wanted_label or row["Label"].casefold() == wanted_label)
        and (not query or any(query in value.casefold() for value in row.values()))
    )
    return list(matched)[:DISPLAY_LIMIT]


def _number(row: dict[str, str], f: str) -> float:
    try:
        value = float(row.get(f, ""))
        return value if math.isfinite(value) else 0
    except (TypeError, ValueError):
        return 0


def _protocol_name(row: dict[str, str]) -> str:
    port = row.get("Dst Port", "").strip()
    if port == "80":
        return "HTTP"
    if port == "443":
        return "HTTPS"
    if port == "53":
        return "DNS"
    proto_num = row.get("Protocol", "").strip()
    if proto_num.isdigit():
        return _PROTOCOL_NAMES.get(int(proto_num), "Unknown")
    return proto_num or "Unknown"


def _timestamp(value: str) -> datetime | None:
    for pattern in ("%d-%m-%Y %H:%M", "%d-%m-%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(value, pattern)
        except ValueError:
            continue
    return None


@dataclass
class _PortTotals:
    flows: int = 0
    bytes: int = 0
    packets: int = 0


@dataclass
class _HourTotals:
    flows: int = 0
    bytes: int = 0
    benign: int = 0
    threats: int = 0


@dataclass
class _FlowSummary:
    total_flows: int = 0
    total_bytes: int = 0
    benign_flows: int = 0
    label_counts: Counter[str] = field(default_factory=Counter)
    ports: dict[str, _PortTotals] = field(default_factory=dict)
    protocol_port_counts: Counter[tuple[str, str]] = field(default_factory=Counter)
    benign_times: Counter[str] = field(default_factory=Counter)
    threat_times: Counter[str] = field(default_factory=Counter)
    benign_bytes_by_time: Counter[str] = field(default_factory=Counter)
    threat_bytes_by_time: Counter[str] = field(default_factory=Counter)
    records: list[dict[str, str | int]] = field(default_factory=list)
    total_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    fwd_packets: int = 0
    bwd_packets: int = 0


def _accumulate_flow(summary: _FlowSummary, row: dict[str, str]) -> None:
    label = row["Label"]
    is_benign = label.casefold() == "benign"
    fwd_b = max(0, int(_number(row, "TotLen Fwd Pkts")))
    bwd_b = max(0, int(_number(row, "TotLen Bwd Pkts")))
    byte_count = fwd_b + bwd_b
    fwd_p = max(0, int(_number(row, "Tot Fwd Pkts")))
    bwd_p = max(0, int(_number(row, "Tot Bwd Pkts")))
    packet_count = fwd_p + bwd_p
    port = row["Dst Port"] or "Unknown"

    summary.total_flows += 1
    summary.total_bytes += byte_count
    summary.total_packets += packet_count
    summary.fwd_bytes += fwd_b
    summary.bwd_bytes += bwd_b
    summary.fwd_packets += fwd_p
    summary.bwd_packets += bwd_p
    summary.benign_flows += int(is_benign)
    summary.label_counts[label] += 1

    port_totals = summary.ports.setdefault(port, _PortTotals())
    port_totals.flows += 1
    port_totals.bytes += byte_count
    port_totals.packets += packet_count
    summary.protocol_port_counts[(_protocol_name(row), port)] += 1

    if is_benign:
        summary.benign_times[row["Timestamp"]] += 1
        summary.benign_bytes_by_time[row["Timestamp"]] += byte_count
    else:
        summary.threat_times[row["Timestamp"]] += 1
        summary.threat_bytes_by_time[row["Timestamp"]] += byte_count


def _merge_summary(target: _FlowSummary, source: _FlowSummary) -> None:
    target.total_flows += source.total_flows
    target.total_bytes += source.total_bytes
    target.total_packets += source.total_packets
    target.fwd_bytes += source.fwd_bytes
    target.bwd_bytes += source.bwd_bytes
    target.fwd_packets += source.fwd_packets
    target.bwd_packets += source.bwd_packets
    target.benign_flows += source.benign_flows
    target.label_counts.update(source.label_counts)
    target.protocol_port_counts.update(source.protocol_port_counts)
    target.benign_times.update(source.benign_times)
    target.threat_times.update(source.threat_times)
    target.benign_bytes_by_time.update(source.benign_bytes_by_time)
    target.threat_bytes_by_time.update(source.threat_bytes_by_time)
    for port, values in source.ports.items():
        totals = target.ports.setdefault(port, _PortTotals())
        totals.flows += values.flows
        totals.bytes += values.bytes
        totals.packets += values.packets


@lru_cache(maxsize=1)
def _read_dataset_sample_summary() -> tuple[int, dict[str, _FlowSummary], _FlowSummary, _FlowSummary]:
    rows, _, scanned = _read_dataset_sample()
    by_label: dict[str, _FlowSummary] = {}
    for row in rows:
        _accumulate_flow(by_label.setdefault(row["Label"], _FlowSummary()), row)

    all_summary = _FlowSummary()
    threat_summary = _FlowSummary()
    for label, summary in by_label.items():
        _merge_summary(all_summary, summary)
        if label.casefold() != "benign":
            _merge_summary(threat_summary, summary)
    return scanned, by_label, all_summary, threat_summary


def _summary_payload(summary: _FlowSummary) -> dict:
    top_ports = sorted(
        (
            {"port": port, "flows": values.flows, "bytes": values.bytes, "packets": values.packets}
            for port, values in summary.ports.items()
        ),
        key=lambda item: (-item["flows"], item["port"]),
    )[:10]
    hourly: dict[datetime, _HourTotals] = {}
    for timestamps, byte_counts, benign in (
        (summary.benign_times, summary.benign_bytes_by_time, True),
        (summary.threat_times, summary.threat_bytes_by_time, False),
    ):
        for value, count in timestamps.items():
            flow_time = _timestamp(value)
            if flow_time is None:
                continue
            hour = flow_time.replace(minute=0, second=0, microsecond=0)
            totals = hourly.setdefault(hour, _HourTotals())
            totals.flows += count
            totals.bytes += byte_counts[value]
            if benign:
                totals.benign += count
            else:
                totals.threats += count

    return {
        "total_flows": summary.total_flows,
        "total_bytes": summary.total_bytes,
        "total_packets": summary.total_packets,
        "benign_flows": summary.benign_flows,
        "threat_flows": summary.total_flows - summary.benign_flows,
        "incoming_bytes": summary.bwd_bytes,
        "outgoing_bytes": summary.fwd_bytes,
        "incoming_packets": summary.bwd_packets,
        "outgoing_packets": summary.fwd_packets,
        "labels": [
            {"name": name, "count": count}
            for name, count in summary.label_counts.most_common()
        ],
        "top_ports": top_ports,
        "trend": [
            {
                "time": hour.strftime("%d %b %H:00"),
                "flows": values.flows,
                "bytes": values.bytes,
                "benign": values.benign,
                "threats": values.threats,
            }
            for hour, values in sorted(hourly.items())[-24:]
        ],
        "records": summary.records,
    }


@lru_cache(maxsize=1)
def _read_full_dataset_summary_cached() -> tuple[int, dict[str, _FlowSummary], _FlowSummary, _FlowSummary]:
    if not DATASET_PATH.is_file():
        raise HTTPException(status_code=503, detail=f"CIC-IDS dataset not found: {DATASET_PATH}")

    by_label: dict[str, _FlowSummary] = {}
    all_records: list[dict[str, str | int]] = []
    threat_records: list[dict[str, str | int]] = []
    fields = (
        "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts",
        "TotLen Fwd Pkts", "TotLen Bwd Pkts", "Flow Byts/s", "Flow Pkts/s", "Label",
    )
    try:
        with DATASET_PATH.open(newline="", encoding="utf-8-sig", errors="replace") as source:
            reader = csv.reader(source)
            header = next(reader, None)
            if not header or "Label" not in header:
                raise HTTPException(status_code=503, detail="CIC-IDS CSV is missing its Label column")
            indexes = {name: header.index(name) for name in fields if name in header}
            if "Label" not in indexes:
                raise HTTPException(status_code=503, detail="CIC-IDS CSV is missing its Label column")

            for values in reader:
                row = {
                    name: values[indexes[name]].strip() if name in indexes and indexes[name] < len(values) else ""
                    for name in fields
                }
                row["Label"] = row["Label"] or "Unknown"
                label_summary = by_label.setdefault(row["Label"], _FlowSummary())
                _accumulate_flow(label_summary, row)
                is_threat = row["Label"].casefold() != "benign"
                if (
                    len(label_summary.records) < 20
                    or len(all_records) < 20
                    or (is_threat and len(threat_records) < 20)
                ):
                    record = {
                        "timestamp": row["Timestamp"],
                        "dst_port": row["Dst Port"] or "Unknown",
                        "protocol": row["Protocol"] or "Unknown",
                        "flow_duration": row.get("Flow Duration", ""),
                        "tot_fwd_pkts": row.get("Tot Fwd Pkts", ""),
                        "tot_bwd_pkts": row.get("Tot Bwd Pkts", ""),
                        "flow_byts_s": row.get("Flow Byts/s", ""),
                        "flow_pkts_s": row.get("Flow Pkts/s", ""),
                        "label": row["Label"],
                        "bytes": max(0, int(
                            _number(row, "TotLen Fwd Pkts") + _number(row, "TotLen Bwd Pkts")
                        )),
                        "packets": max(0, int(
                            _number(row, "Tot Fwd Pkts") + _number(row, "Tot Bwd Pkts")
                        )),
                    }
                    if len(label_summary.records) < 20:
                        label_summary.records.append(record)
                    if len(all_records) < 20:
                        all_records.append(record)
                    if is_threat and len(threat_records) < 20:
                        threat_records.append(record)
    except (OSError, csv.Error) as exc:
        raise HTTPException(status_code=503, detail=f"Could not read CIC-IDS dataset: {exc}") from exc

    all_flows = _FlowSummary(records=all_records)
    threat_flows = _FlowSummary(records=threat_records)
    for label, summary in by_label.items():
        _merge_summary(all_flows, summary)
        if label.casefold() != "benign":
            _merge_summary(threat_flows, summary)
    return all_flows.total_flows, by_label, all_flows, threat_flows


def _read_full_dataset_summary() -> tuple[int, dict[str, _FlowSummary], _FlowSummary, _FlowSummary]:
    with _FULL_DATASET_SUMMARY_LOCK:
        return _read_full_dataset_summary_cached()


def _classify_risk(label: str) -> str:
    """Classify a threat label into risk tier: dangerous | moderate | mistake."""
    lower = label.casefold()
    if lower == "benign":
        return "benign"
    for key, risk in RISK_MAP.items():
        if key in lower:
            return risk
    return "moderate"


# ─── API Endpoints ────────────────────────────────────────────────────────────

@router.get("/api/monitoring/summary")
def monitoring_summary(
    label: str = "",
    threats_only: bool = False,
    sampled: bool = False,
    user: User = Depends(get_current_user),
):
    _require_monitoring_access(user)
    read_summary = _read_dataset_sample_summary if sampled else _read_full_dataset_summary
    scanned, by_label, all_summary, threat_summary = read_summary()
    available_labels = sorted(by_label)
    selected_label = next(
        (name for name in available_labels if name.casefold() == label.strip().casefold()),
        None,
    )
    if threats_only:
        if label.strip() and selected_label is None:
            summary = _FlowSummary()
        else:
            summary = by_label.get(selected_label, _FlowSummary()) if selected_label else threat_summary
        if selected_label and selected_label.casefold() == "benign":
            summary = _FlowSummary()
    else:
        summary = (
            by_label.get(selected_label, _FlowSummary())
            if label.strip()
            else all_summary
        )
    return {
        "source": (
            f"CIC-IDS 2018 first {scanned:,} rows"
            if sampled else "CIC-IDS 2018 full CSV"
        ),
        "scope": "sample" if sampled else "full",
        "scanned": scanned,
        "available_labels": available_labels,
        **_summary_payload(summary),
    }


@router.get("/api/monitoring/traffic")
def traffic_analysis(
    ip: str = "",
    protocol: str = "",
    port: str = "",
    sampled: bool = False,
    user: User = Depends(get_current_user),
):
    """Task 2 — Traffic analysis: packets, bytes, top IPs, in/out, timeline, filters."""
    _require_monitoring_access(user)
    read_summary = _read_dataset_sample_summary if sampled else _read_full_dataset_summary
    scanned, _, all_summary, _ = read_summary()

    # Build synthetic IP stats (CIC-IDS 2018 has no Src/Dst IP columns)
    src_counter, dst_counter = _synthetic_ip_counts(scanned)

    # Apply IP filter if provided
    ip_filter = ip.strip()
    protocol_filter = protocol.strip().casefold()
    port_filter = port.strip()

    # Protocol and port counts are collected during the cached full-summary scan.
    proto_counts: Counter[str] = Counter()
    port_counts: Counter[str] = Counter()
    for (proto_name, destination_port), count in all_summary.protocol_port_counts.items():
        if protocol_filter and proto_name.casefold() != protocol_filter:
            continue
        if port_filter and destination_port != port_filter:
            continue
        proto_counts[proto_name] += count
        port_counts[destination_port or "Unknown"] += count

    top_src = [{"ip": ip_addr, "packets": cnt} for ip_addr, cnt in src_counter.most_common(10)]
    top_dst = [{"ip": ip_addr, "packets": cnt} for ip_addr, cnt in dst_counter.most_common(10)]

    # Apply IP filter to top IPs
    if ip_filter:
        top_src = [r for r in top_src if ip_filter in r["ip"]]
        top_dst = [r for r in top_dst if ip_filter in r["ip"]]

    # Protocol distribution
    proto_dist = [{"protocol": p, "count": c} for p, c in proto_counts.most_common()]
    top_ports = [{"port": p, "count": c} for p, c in port_counts.most_common(10)]

    return {
        "source": (
            f"CIC-IDS 2018 first {scanned:,} rows"
            if sampled else "CIC-IDS 2018 full CSV"
        ),
        "scope": "sample" if sampled else "full",
        "scanned": scanned,
        "total_packets": all_summary.total_packets,
        "total_bytes": all_summary.total_bytes,
        "total_flows": all_summary.total_flows,
        "incoming_bytes": all_summary.bwd_bytes,
        "outgoing_bytes": all_summary.fwd_bytes,
        "incoming_packets": all_summary.bwd_packets,
        "outgoing_packets": all_summary.fwd_packets,
        "top_src_ips": top_src,
        "top_dst_ips": top_dst,
        "protocol_distribution": proto_dist,
        "top_ports": top_ports,
        "note": "Source/Destination IPs are synthetically generated for demo (CIC-IDS 2018 CSV contains no IP columns).",
        "filters_applied": {
            "ip": ip_filter or None,
            "protocol": protocol_filter or None,
            "port": port_filter or None,
        },
    }


@router.get("/api/monitoring/behavior")
def network_behavior(
    label: str = "",
    q: str = "",
    protocol: str = "",
    port: str = "",
    page: int = 1,
    user: User = Depends(get_current_user),
):
    """Sub-section 1 — Network Behavior Analysis: paginated technical table."""
    _require_monitoring_access(user)
    if page < 1:
        raise HTTPException(status_code=422, detail="page must be at least 1")
    rows, labels, scanned = _read_dataset_sample()

    protocol_filter = protocol.strip().casefold()
    port_filter = port.strip()

    filtered = []
    for row in rows:
        label_ok = not label.strip() or row["Label"].casefold() == label.strip().casefold()
        q_ok = not q.strip() or any(q.strip().casefold() in v.casefold() for v in row.values())
        proto_name = _protocol_name(row)
        proto_ok = not protocol_filter or proto_name.casefold() == protocol_filter
        port_ok = not port_filter or (row.get("Dst Port", "") == port_filter)
        if label_ok and q_ok and proto_ok and port_ok:
            filtered.append({**row, "protocol_name": proto_name})

    page_size = 50
    total = len(filtered)
    start = (page - 1) * page_size
    page_rows = filtered[start: start + page_size]

    return {
        "rows": page_rows,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, math.ceil(total / page_size)),
        "available_labels": sorted(labels),
        "scanned": scanned,
    }


@router.get("/api/monitoring/suspicious-activity")
def suspicious_activity(
    q: str = "",
    label: str = "",
    risk: str = "",
    protocol: str = "",
    port: str = "",
    user: User = Depends(get_current_user),
):
    """Sub-section 2 — Suspicious Activity: new IPs + non-benign rows."""
    _require_monitoring_access(user)
    rows, _, scanned = _read_dataset_sample()
    suspicious = _suspicious_rows(rows)
    query = q.strip().casefold()
    label_filter = label.strip().casefold()
    risk_filter = risk.strip().casefold()
    protocol_filter = protocol.strip().casefold()
    port_filter = port.strip()

    filtered = []
    for item in suspicious:
        if label_filter and label_filter not in item["label"].casefold():
            continue
        if risk_filter and risk_filter != item["risk"].casefold():
            continue
        if protocol_filter and protocol_filter != item["protocol"].casefold():
            continue
        if port_filter and port_filter != item["dst_port"]:
            continue
        if query and not any(query in str(value).casefold() for value in item.values()):
            continue
        filtered.append(item)

    return {"rows": filtered[:200], "total": len(filtered), "scanned": scanned}


def _suspicious_rows(rows: list[dict[str, str]]) -> list[dict]:
    # Known/trusted ports for internal traffic
    trusted_ports = {"80", "443", "22", "53", "25", "110", "143", "21", "8080"}
    suspicious = []
    demo_rng = random.Random(42)
    for idx, row in enumerate(rows):
        label = row["Label"]
        if label.casefold() == "benign":
            continue
        proto_name = _protocol_name(row)
        dst_port = row.get("Dst Port", "Unknown")
        reason = []
        if label.casefold() != "benign":
            reason.append(f"Non-benign traffic: {label}")
        if dst_port not in trusted_ports and dst_port != "Unknown":
            reason.append(f"Unusual destination port: {dst_port}")
        risk = _classify_risk(label)
        item = {
            "id": idx,
            "timestamp": row["Timestamp"],
            "dst_port": dst_port,
            "protocol": proto_name,
            "label": label,
            "risk": risk,
            "bytes": max(0, int(_number(row, "TotLen Fwd Pkts") + _number(row, "TotLen Bwd Pkts"))),
            "packets": max(0, int(_number(row, "Tot Fwd Pkts") + _number(row, "Tot Bwd Pkts"))),
            "reason": "; ".join(reason) or "Flagged by classifier",
            # Synthetic IPs for demo
            "src_ip": demo_rng.choice(_EXTERNAL_IPS),
            "dst_ip": demo_rng.choice(_INTERNAL_IPS),
        }
        suspicious.append(item)

    return suspicious


class AlertIncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "investigating", "resolved"]
    priority: Literal["critical", "high", "medium", "low"]
    assignment: Literal["keep", "assign_to_me", "unassigned", "select_user"] = "keep"
    assigned_to_id: int | None = None
    note: str = Field(default="", max_length=500)
    resolution_message: str = Field(default="", max_length=500)


@router.get("/api/monitoring/alerts")
def list_alerts(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Return alert candidates from the historical dataset with persisted incident state."""
    _require_lead_or_admin(user)
    rows, _, scanned = _read_dataset_sample()
    alerts = _suspicious_rows(rows)[:200]
    flow_ids = [alert["id"] for alert in alerts]
    incidents = db.query(AlertIncident).filter(AlertIncident.flow_id.in_(flow_ids)).all()
    incident_by_flow = {incident.flow_id: incident for incident in incidents}
    assigned_ids = {incident.assigned_to_id for incident in incidents if incident.assigned_to_id}
    assigned_users = {
        user_id: name
        for user_id, name in db.query(User.id, User.name).filter(User.id.in_(assigned_ids)).all()
    } if assigned_ids else {}
    assignee_rows = (
        db.query(User.id, User.name, User.email, Role.role_name)
        .join(User.roles)
        .filter(User.status == "active", Role.role_name.in_((ANALYST, LEAD)))
        .order_by(User.name, User.email)
        .all()
    )
    assignees_by_id = {}
    for user_id, name, email, role_name in assignee_rows:
        assignee = assignees_by_id.setdefault(
            user_id, {"id": user_id, "name": name, "email": email, "roles": []},
        )
        if role_name not in assignee["roles"]:
            assignee["roles"].append(role_name)
    assignees = list(assignees_by_id.values())

    payload = []
    for alert in alerts:
        incident = incident_by_flow.get(alert["id"])
        default_priority = "high" if alert["risk"] == "dangerous" else "medium"
        payload.append({
            **alert,
            "status": incident.status if incident else "open",
            "priority": incident.priority if incident else default_priority,
            "assigned_to_id": incident.assigned_to_id if incident else None,
            "assigned_to": assigned_users.get(incident.assigned_to_id) if incident else None,
            "note": incident.note if incident else "",
            "updated_at": incident.updated_at.isoformat() if incident else None,
        })

    return {
        "alerts": payload,
        "assignees": assignees,
        "scanned": scanned,
        "source": "CIC-IDS 2018 historical dataset sample",
        "refreshed_at": utcnow().isoformat(),
        "summary": {
            "total": len(payload),
            "open": sum(alert["status"] == "open" for alert in payload),
            "investigating": sum(alert["status"] == "investigating" for alert in payload),
            "resolved": sum(alert["status"] == "resolved" for alert in payload),
            "critical": sum(alert["priority"] == "critical" for alert in payload),
            "high": sum(alert["priority"] == "high" for alert in payload),
        },
    }


@router.put("/api/monitoring/alerts/{alert_id}/incident")
def update_alert_incident(
    alert_id: int,
    body: AlertIncidentUpdate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update an alert's incident priority, ownership, status, and analyst note."""
    _require_lead_or_admin(user)
    rows, _, _ = _read_dataset_sample()
    alert = next((item for item in _suspicious_rows(rows) if item["id"] == alert_id), None)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found in the monitored dataset sample")

    incident = db.query(AlertIncident).filter(AlertIncident.flow_id == alert_id).first()
    if incident is None:
        incident = AlertIncident(
            flow_id=alert_id,
            priority="high" if alert["risk"] == "dangerous" else "medium",
        )
        db.add(incident)
    previous_status = incident.status
    previous_assignee_id = incident.assigned_to_id

    if body.assignment == "select_user":
        assignee = db.query(User).filter(
            User.id == body.assigned_to_id,
            User.status == "active",
        ).first()
        if assignee is None or not _role_names(assignee) & {ANALYST, LEAD}:
            raise HTTPException(status_code=400, detail="Choose an active analyst or team lead")
        incident.assigned_to_id = assignee.id
    elif body.assignment == "assign_to_me":
        incident.assigned_to_id = user.id
    elif body.assignment == "unassigned":
        incident.assigned_to_id = None

    if body.status == "resolved" and previous_status != "resolved":
        if incident.assigned_to_id is None:
            raise HTTPException(status_code=400, detail="Assign this incident before resolving it")
        assignee = db.query(User).filter(
            User.id == incident.assigned_to_id,
            User.status == "active",
        ).first()
        if assignee is None or not _role_names(assignee) & {ANALYST, LEAD}:
            raise HTTPException(status_code=400, detail="Assign this incident to an active analyst or team lead")
        if not body.resolution_message.strip():
            raise HTTPException(status_code=422, detail="Enter a resolution message for the assignee")

    incident.status = body.status
    incident.priority = body.priority
    incident.note = body.note.strip()
    incident.updated_at = utcnow()
    if incident.assigned_to_id != previous_assignee_id and incident.assigned_to_id is not None:
        db.add(IncidentNotification(
            recipient_user_id=incident.assigned_to_id,
            actor_user_id=user.id,
            flow_id=alert_id,
            kind="incident_assigned",
            message=f"Incident #{alert_id} ({alert['label']}) was assigned to you by {user.name}.",
        ))
    if body.status == "resolved" and previous_status != "resolved":
        db.add(IncidentNotification(
            recipient_user_id=incident.assigned_to_id,
            actor_user_id=user.id,
            flow_id=alert_id,
            kind="incident_resolved",
            message=body.resolution_message.strip(),
        ))
    db.add(AuditLog(
        actor_user_id=user.id,
        action="alert.incident.update",
        target_type="alert",
        target_id=alert_id,
        status="success",
        details=f"status={body.status}; priority={body.priority}",
    ))
    db.commit()
    return {
        "flow_id": incident.flow_id,
        "status": incident.status,
        "priority": incident.priority,
        "assigned_to_id": incident.assigned_to_id,
        "note": incident.note,
        "updated_at": incident.updated_at.isoformat(),
    }


@router.get("/api/monitoring/notifications")
def security_notifications(
    since: datetime | None = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return high-priority incident alerts and reviews of an analyst's reports."""
    roles = _role_names(user)
    if not roles & {ADMIN, LEAD, ANALYST}:
        raise HTTPException(status_code=403, detail="Security notifications are not available to this user")
    if since is not None and since.tzinfo is not None:
        since = since.astimezone(timezone.utc).replace(tzinfo=None)
    notification_cutoff = since or (utcnow() - timedelta(days=7))

    incidents = db.query(AlertIncident).filter(
        AlertIncident.updated_at > notification_cutoff,
        AlertIncident.priority.in_(("critical", "high")),
        AlertIncident.status != "resolved",
        AlertIncident.assigned_to_id == user.id,
    ).order_by(AlertIncident.updated_at.desc()).limit(50).all()
    alerts_by_id = {
        alert["id"]: alert
        for alert in _suspicious_rows(_read_dataset_sample()[0])
        if alert["id"] in {incident.flow_id for incident in incidents}
    } if incidents else {}

    notifications = []
    for incident in incidents:
        alert = alerts_by_id.get(incident.flow_id)
        if alert is None:
            continue
        notifications.append({
            "id": f"incident-{incident.id}-{incident.updated_at.isoformat()}",
            "kind": "high_priority_incident",
            "title": f"{incident.priority.title()} threat alert",
            "message": (
                f"{alert['label']} · {alert['src_ip']} → {alert['dst_ip']} · "
                f"{alert['protocol']} port {alert['dst_port']} · {incident.status}"
            ),
            "created_at": incident.updated_at.isoformat(),
        })

    reports = db.query(SuspiciousReport).filter(
        SuspiciousReport.reported_by_id == user.id,
        SuspiciousReport.reviewed_at.is_not(None),
        SuspiciousReport.reviewed_at > notification_cutoff,
    ).order_by(SuspiciousReport.reviewed_at.desc()).limit(50).all() if ANALYST in roles else []
    for report in reports:
        flow = json.loads(report.flow_snapshot)
        notifications.append({
            "id": f"report-{report.id}-{report.reviewed_at.isoformat()}",
            "kind": "report_review",
            "title": "Your suspicious-activity report was reviewed",
            "message": (
                f"Report #{report.id} · {flow.get('label', 'Suspicious flow')} · "
                f"{'action taken' if report.status == 'actioned' else 'dismissed'}"
                + (f" · {report.lead_note}" if report.lead_note else "")
            ),
            "created_at": report.reviewed_at.isoformat(),
        })

    private_messages = db.query(IncidentNotification).filter(
        IncidentNotification.recipient_user_id == user.id,
        IncidentNotification.created_at > notification_cutoff,
    ).order_by(IncidentNotification.created_at.desc()).limit(50).all()
    for notification in private_messages:
        notifications.append({
            "id": f"incident-message-{notification.id}",
            "kind": notification.kind,
            "title": (
                "Incident assigned to you"
                if notification.kind == "incident_assigned"
                else "Incident resolved"
            ),
            "message": notification.message,
            "created_at": notification.created_at.isoformat(),
        })

    notifications.sort(key=lambda notification: notification["created_at"], reverse=True)
    return {"notifications": list(reversed(notifications[:50]))}


@router.get("/api/monitoring/patterns")
def pattern_recognition(
    q: str = "",
    protocol: str = "",
    port: str = "",
    user: User = Depends(get_current_user),
):
    """Sub-section 3 — Pattern Recognition: regular packet transfers, common ports/protocols."""
    _require_monitoring_access(user)
    rows, labels, scanned = _read_dataset_sample()
    query = q.strip().casefold()
    protocol_filter = protocol.strip().casefold()
    port_filter = port.strip()
    benign_rows = []
    for row in rows:
        if row["Label"].casefold() != "benign":
            continue
        proto_name = _protocol_name(row)
        dst_port = row.get("Dst Port", "Unknown") or "Unknown"
        if protocol_filter and protocol_filter != proto_name.casefold():
            continue
        if port_filter and port_filter != dst_port:
            continue
        if query and not any(query in value.casefold() for value in (
            row.get("Timestamp", ""),
            dst_port,
            proto_name,
            row.get("Tot Fwd Pkts", ""),
            row.get("Tot Bwd Pkts", ""),
            row.get("Flow Duration", ""),
        )):
            continue
        benign_rows.append(row)

    # Common ports
    port_counter: Counter[str] = Counter()
    proto_counter: Counter[str] = Counter()
    hour_counter: Counter[str] = Counter()

    for row in benign_rows:
        port_counter[row.get("Dst Port", "Unknown")] += 1
        proto_name = _protocol_name(row)
        proto_counter[proto_name] += 1
        ts = _timestamp(row.get("Timestamp", ""))
        if ts:
            hour_counter[ts.strftime("%H:00")] += 1

    # Regular packet transfers (top benign sample)
    sample = benign_rows[:100]
    regular_flows = []
    for idx, row in enumerate(sample):
        proto_name = _protocol_name(row)
        regular_flows.append({
            "id": idx,
            "timestamp": row["Timestamp"],
            "dst_port": row.get("Dst Port", "Unknown"),
            "protocol": proto_name,
            "tot_fwd_pkts": row.get("Tot Fwd Pkts", ""),
            "tot_bwd_pkts": row.get("Tot Bwd Pkts", ""),
            "bytes": max(0, int(_number(row, "TotLen Fwd Pkts") + _number(row, "TotLen Bwd Pkts"))),
            "flow_duration": row.get("Flow Duration", ""),
        })

    return {
        "regular_flows": regular_flows,
        "common_ports": [{"port": p, "count": c} for p, c in port_counter.most_common(15)],
        "common_protocols": [{"protocol": p, "count": c} for p, c in proto_counter.most_common()],
        "peak_hours": [{"hour": h, "count": c} for h, c in sorted(hour_counter.items())],
        "total_benign": len(benign_rows),
        "scanned": scanned,
    }


@router.get("/api/monitoring/anomaly-classification")
def anomaly_classification(user: User = Depends(get_current_user)):
    """Sub-section 4 — Anomaly Classification: risk levels for detected threats."""
    _require_monitoring_access(user)
    rows, labels, scanned = _read_dataset_sample()

    dangerous, moderate, mistake = [], [], []
    for idx, row in enumerate(rows):
        label = row["Label"]
        if label.casefold() == "benign":
            continue
        risk = _classify_risk(label)
        entry = {
            "id": idx,
            "timestamp": row["Timestamp"],
            "dst_port": row.get("Dst Port", "Unknown"),
            "protocol": _protocol_name(row),
            "label": label,
            "risk": risk,
            "bytes": max(0, int(_number(row, "TotLen Fwd Pkts") + _number(row, "TotLen Bwd Pkts"))),
            "packets": max(0, int(_number(row, "Tot Fwd Pkts") + _number(row, "Tot Bwd Pkts"))),
            "assessment": (
                "High-confidence threat — immediate action recommended." if risk == "dangerous"
                else "Moderate risk — monitor and investigate." if risk == "moderate"
                else "Possible false positive — verify before acting."
            ),
        }
        if risk == "dangerous":
            dangerous.append(entry)
        elif risk == "moderate":
            moderate.append(entry)
        else:
            mistake.append(entry)

    # Risk counts by label
    label_risk = {}
    for label_name in labels:
        if label_name.casefold() != "benign":
            label_risk[label_name] = _classify_risk(label_name)

    return {
        "dangerous": dangerous[:50],
        "moderate": moderate[:50],
        "mistake": mistake[:50],
        "counts": {
            "dangerous": len(dangerous),
            "moderate": len(moderate),
            "mistake": len(mistake),
        },
        "label_risk_map": label_risk,
        "scanned": scanned,
    }


def _sgd_feature_row(row: dict[str, str]) -> dict[str, float | str]:
    features: dict[str, float | str] = {
        f"protocol={row.get('Protocol', '').strip() or 'unknown'}": 1.0,
        f"destination_port={row.get('Dst Port', '').strip() or 'unknown'}": 1.0,
    }
    for field_name in SGD_NUMERIC_FIELDS:
        value = max(0.0, _number(row, field_name))
        features[f"log_{field_name}"] = math.log1p(value) / 40
    return features


def _prediction_risk_tier(probability_pct: float) -> str:
    if probability_pct >= 70:
        return "dangerous"
    if probability_pct >= 35:
        return "moderate"
    return "mistake"


@lru_cache(maxsize=1)
def _sgd_model_bundle_cached() -> tuple[FeatureHasher, SGDClassifier, dict]:
    if not DATASET_PATH.is_file():
        raise HTTPException(status_code=503, detail=f"CIC-IDS dataset not found: {DATASET_PATH}")

    hasher = FeatureHasher(n_features=2**18, input_type="dict", alternate_sign=False)
    classifier = SGDClassifier(
        loss="log_loss",
        alpha=0.0001,
        class_weight={0: 1.0, 1: 1.5},
        average=True,
        random_state=42,
    )
    train_features: list[dict[str, float | str]] = []
    train_labels: list[int] = []
    holdout_features: list[dict[str, float | str]] = []
    holdout_labels: list[int] = []
    holdout_rows: list[dict[str, str]] = []
    training_started = False
    total_flows = 0
    threat_flows = 0

    def train_batch() -> None:
        nonlocal training_started
        if not train_features:
            return
        matrix = hasher.transform(train_features)
        if training_started:
            classifier.partial_fit(matrix, train_labels)
        else:
            classifier.partial_fit(matrix, train_labels, classes=[0, 1])
            training_started = True
        train_features.clear()
        train_labels.clear()

    try:
        with DATASET_PATH.open(newline="", encoding="utf-8-sig", errors="replace") as source:
            reader = csv.DictReader(source)
            required_fields = {"Label", "Protocol", "Dst Port", *SGD_NUMERIC_FIELDS}
            if not reader.fieldnames or not required_fields.issubset(reader.fieldnames):
                raise HTTPException(
                    status_code=503,
                    detail="CIC-IDS CSV is missing columns required for SGD intrusion prediction",
                )
            for index, row in enumerate(reader):
                label = (row.get("Label") or "").strip() or "Unknown"
                target = int(label.casefold() != "benign")
                total_flows += 1
                threat_flows += target
                feature_row = _sgd_feature_row(row)
                if index % SGD_HOLDOUT_MODULUS == 0:
                    holdout_features.append(feature_row)
                    holdout_labels.append(target)
                    holdout_rows.append({
                        "timestamp": (row.get("Timestamp") or "").strip(),
                        "protocol": (row.get("Protocol") or "Unknown").strip(),
                        "dst_port": (row.get("Dst Port") or "Unknown").strip(),
                        "label": label,
                    })
                else:
                    train_features.append(feature_row)
                    train_labels.append(target)
                    if len(train_features) >= SGD_BATCH_SIZE:
                        train_batch()
            train_batch()
    except (OSError, csv.Error) as exc:
        raise HTTPException(status_code=503, detail=f"Could not train SGD intrusion model: {exc}") from exc

    if not training_started or len(set(holdout_labels)) != 2:
        raise HTTPException(
            status_code=503,
            detail="CIC-IDS data must contain benign and attack records in the training and holdout sets",
        )

    holdout_matrix = hasher.transform(holdout_features)
    predicted_labels = classifier.predict(holdout_matrix)
    probabilities = classifier.predict_proba(holdout_matrix)[:, 1]
    metrics = {
        "accuracy_pct": round(float(accuracy_score(holdout_labels, predicted_labels) * 100), 2),
        "precision_pct": round(float(precision_score(holdout_labels, predicted_labels, zero_division=0) * 100), 2),
        "recall_pct": round(float(recall_score(holdout_labels, predicted_labels, zero_division=0) * 100), 2),
        "f1_pct": round(float(f1_score(holdout_labels, predicted_labels, zero_division=0) * 100), 2),
    }
    ranked_predictions = sorted(
        zip(holdout_rows, predicted_labels, probabilities),
        key=lambda item: float(item[2]),
        reverse=True,
    )[:10]
    sample_predictions = []
    for row, prediction, probability in ranked_predictions:
        probability_pct = round(float(probability) * 100, 2)
        sample_predictions.append({
            **row,
            "actual_class": "Attack" if row["label"].casefold() != "benign" else "Benign",
            "predicted_class": "Attack" if int(prediction) == 1 else "Benign",
            "attack_probability_pct": probability_pct,
            "risk_score": round(probability_pct),
            "risk_tier": _prediction_risk_tier(probability_pct),
        })

    payload = {
        "source": "CIC-IDS 2018 historical data",
        "method": "SGD logistic classifier with flow features and a deterministic 5% holdout",
        "is_trained_model": True,
        "dataset_flows": total_flows,
        "threat_flows": threat_flows,
        "training_flows": total_flows - len(holdout_labels),
        "holdout_flows": len(holdout_labels),
        "validation": metrics,
        "sample_predictions": sample_predictions,
        "note": (
            "Trained on the full historical CSV and evaluated on every twentieth flow held out from training. "
            "Attack scores are uncalibrated estimates, not live traffic predictions; validate before production use."
        ),
    }
    return hasher, classifier, payload


def _sgd_model_bundle() -> tuple[FeatureHasher, SGDClassifier, dict]:
    with _SGD_MODEL_LOCK:
        return _sgd_model_bundle_cached()


def _sgd_prediction_payload() -> dict:
    return _sgd_model_bundle()[2]


@router.get("/api/monitoring/prediction")
def intrusion_prediction(user: User = Depends(get_current_user)):
    """Train and evaluate a defensive SGD classifier on historical flow data."""
    _require_monitoring_access(user)
    return _sgd_prediction_payload()


@router.post("/api/monitoring/prediction/score")
def score_intrusion_flow(data: FlowScoreIn, user: User = Depends(get_current_user)):
    """Score one submitted flow with the trained defensive SGD classifier."""
    _require_monitoring_access(user)
    hasher, classifier, _ = _sgd_model_bundle()
    row = {
        "Protocol": str(data.protocol),
        "Dst Port": str(data.dst_port),
        "Flow Duration": str(data.flow_duration),
        "Tot Fwd Pkts": str(data.tot_fwd_pkts),
        "Tot Bwd Pkts": str(data.tot_bwd_pkts),
        "TotLen Fwd Pkts": str(data.tot_len_fwd_pkts),
        "TotLen Bwd Pkts": str(data.tot_len_bwd_pkts),
        "Flow Byts/s": str(data.flow_byts_s),
        "Flow Pkts/s": str(data.flow_pkts_s),
    }
    features = hasher.transform([_sgd_feature_row(row)])
    predicted_attack = int(classifier.predict(features)[0]) == 1
    probability_pct = round(float(classifier.predict_proba(features)[0, 1]) * 100, 2)
    risk_tier = _prediction_risk_tier(probability_pct)
    recommended_action = {
        "dangerous": "Prioritize review; correlate related flows and validate before containment.",
        "moderate": "Increase monitoring and compare with adjacent flows before escalating.",
        "mistake": "Continue routine monitoring; reassess if related alerts or flows appear.",
    }[risk_tier]
    return {
        "predicted_class": "Attack" if predicted_attack else "Benign",
        "attack_probability_pct": probability_pct,
        "risk_score": round(probability_pct),
        "risk_tier": risk_tier,
        "next_outlook": (
            "The model predicts attack-like behavior in this flow; investigate related activity."
            if predicted_attack
            else "The model predicts benign behavior for this flow; no immediate attack signal is identified."
        ),
        "recommended_action": recommended_action,
        "note": (
            "This is a per-flow classification, not a forecast of future network traffic. "
            "The probability is an uncalibrated model score."
        ),
    }


@router.get("/api/monitoring/forecast")
def intrusion_forecast(user: User = Depends(get_current_user)):
    """Provide a separate empirical historical forecast for defensive triage."""
    _require_monitoring_access(user)
    scanned, by_label, all_flows, threat_summary = _read_full_dataset_summary()

    severity_scores = {"benign": 0, "mistake": 25, "moderate": 55, "dangerous": 90}
    threat_count = threat_summary.total_flows
    average_threat_severity = (
        sum(
            summary.total_flows * severity_scores[_classify_risk(label)]
            for label, summary in by_label.items()
            if label.casefold() != "benign"
        ) / threat_count
        if threat_count else 0
    )
    attack_probability = (
        threat_count / all_flows.total_flows * 100
        if all_flows.total_flows else 0
    )
    overall_risk_score = attack_probability * average_threat_severity / 100

    hourly: dict[datetime, dict[str, int]] = {}
    label_probabilities = []
    for label, summary in by_label.items():
        count = summary.total_flows
        if label.casefold() == "benign":
            continue
        severity = severity_scores[_classify_risk(label)]
        label_probability = (
            count / all_flows.total_flows * 100
            if all_flows.total_flows else 0
        )
        label_probabilities.append({
            "label": label,
            "flows": count,
            "attack_probability_pct": round(label_probability, 2),
            "risk_score": round(severity * label_probability / 100, 1),
            "risk_tier": _classify_risk(label),
        })

        for timestamp, flow_count in summary.threat_times.items():
            flow_time = _timestamp(timestamp)
            if flow_time is None:
                continue
            hour = flow_time.replace(minute=0, second=0, microsecond=0)
            slot = hourly.setdefault(hour, {"flows": 0, "threats": 0})
            slot["flows"] += flow_count
            slot["threats"] += flow_count

    benign_summary = next(
        (summary for label, summary in by_label.items() if label.casefold() == "benign"),
        None,
    )
    if benign_summary:
        for timestamp, flow_count in benign_summary.benign_times.items():
            flow_time = _timestamp(timestamp)
            if flow_time is None:
                continue
            hour = flow_time.replace(minute=0, second=0, microsecond=0)
            slot = hourly.setdefault(hour, {"flows": 0, "threats": 0})
            slot["flows"] += flow_count

    ordered_hours = sorted(hourly)
    forecasts = []
    if ordered_hours:
        history_by_hour: dict[int, list[dict[str, int]]] = {}
        for hour, values in hourly.items():
            history_by_hour.setdefault(hour.hour, []).append(values)
        overall_history = list(hourly.values())
        last_observed = ordered_hours[-1]

        for offset in range(1, 7):
            forecast_time = last_observed + timedelta(hours=offset)
            matching_history = history_by_hour.get(forecast_time.hour, [])
            baseline = matching_history or overall_history
            average_flows = sum(item["flows"] for item in baseline) / len(baseline)
            average_threats = sum(item["threats"] for item in baseline) / len(baseline)
            probability = average_threats / average_flows * 100 if average_flows else 0
            forecasts.append({
                "time": forecast_time.isoformat(timespec="minutes"),
                "hour": forecast_time.strftime("%H:00"),
                "attack_probability_pct": round(probability, 2),
                "projected_flows": round(average_flows),
                "projected_threat_flows": round(average_threats),
                "risk_score": round(probability * average_threat_severity / 100, 1),
                "historical_observations": len(matching_history),
            })

    label_probabilities.sort(key=lambda item: (-item["flows"], item["label"]))
    risk_tier = (
        "high" if overall_risk_score >= 40
        else "elevated" if overall_risk_score >= 15
        else "low"
    )
    return {
        "source": "CIC-IDS 2018 historical data",
        "method": (
            "Empirical hour-of-day baseline; risk score is attack probability "
            "weighted by label severity; not a trained or calibrated model"
        ),
        "is_trained_model": False,
        "dataset_flows": scanned,
        "threat_flows": threat_count,
        "attack_probability_pct": round(attack_probability, 2),
        "average_threat_severity": round(average_threat_severity, 1),
        "risk_score": round(overall_risk_score, 1),
        "risk_tier": risk_tier,
        "last_observed_at": ordered_hours[-1].isoformat(timespec="minutes") if ordered_hours else None,
        "forecast_horizon_hours": 6,
        "forecasts": forecasts,
        "threat_labels": label_probabilities[:10],
        "note": (
            "Historical demo forecast for analyst triage only. It does not predict live network activity "
            "and must not be used as a substitute for a validated production model."
        ),
    }


# ─── Suspicious Reports (Analyst → Team Lead workflow) ────────────────────────

class ReportIn(BaseModel):
    flow_id: int
    flow_snapshot: dict
    reason: str = ""


class ActionIn(BaseModel):
    action: str   # "take_action" | "dismiss"
    note: str = ""


@router.get("/api/monitoring/reports")
def list_reports(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """List suspicious reports. Leads/Admins see all; Analysts see their own."""
    _require_monitoring_access(user)
    roles = _role_names(user)
    reports = db.query(SuspiciousReport).order_by(SuspiciousReport.created_at.desc()).all()
    if not roles & {ADMIN, LEAD}:
        reports = [r for r in reports if r.reported_by_id == user.id]
    return [
        {
            "id": r.id,
            "reporter": r.reporter_name,
            "flow_snapshot": json.loads(r.flow_snapshot),
            "reason": r.reason,
            "status": r.status,
            "lead_note": r.lead_note,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else None,
        }
        for r in reports
    ]


@router.post("/api/monitoring/reports")
def create_report(body: ReportIn, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Analyst submits a suspicious flow report to their team lead."""
    _require_monitoring_access(user)
    if ANALYST not in _role_names(user):
        raise HTTPException(status_code=403, detail="Only Security Analysts can submit reports")
    report = SuspiciousReport(
        reported_by_id=user.id,
        reporter_name=user.name,
        flow_snapshot=json.dumps(body.flow_snapshot),
        reason=body.reason[:500] if body.reason else "",
        status="pending",
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return {"id": report.id, "status": report.status}


@router.post("/api/monitoring/reports/{report_id}/action")
def action_report(
    report_id: int,
    body: ActionIn,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Team Lead takes action or dismisses a suspicious report."""
    _require_lead_or_admin(user)
    report = db.get(SuspiciousReport, report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    if report.status != "pending":
        raise HTTPException(status_code=409, detail="This report has already been reviewed")
    if body.action not in {"take_action", "dismiss"}:
        raise HTTPException(status_code=400, detail="action must be 'take_action' or 'dismiss'")
    report.status = "actioned" if body.action == "take_action" else "dismissed"
    report.lead_note = body.note[:500] if body.note else ""
    report.reviewed_at = utcnow()
    db.commit()
    return {"id": report.id, "status": report.status}


# ─── Legacy HTML pages (kept for backward compatibility) ─────────────────────

@router.get("/monitoring/activity", response_class=HTMLResponse)
def activity_page(request: Request, label: str = "", q: str = "",
                  user: User = Depends(get_current_user)):
    _require_monitoring_access(user)
    rows, labels, scanned = _read_dataset_sample()
    return templates.TemplateResponse(
        request, "dataset_activity.html",
        _page_context(user, "/monitoring/activity", page_title="Network Activity",
                      rows=_matching_rows(rows, label, q), labels=labels,
                      scanned=scanned, total_labels=sum(labels.values()),
                      selected_label=label, search=q, alerts_only=False),
    )


@router.get("/monitoring/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, label: str = "", q: str = "",
                user: User = Depends(get_current_user)):
    _require_lead_or_admin(user)
    rows, labels, scanned = _read_dataset_sample()
    attacks = [row for row in rows if row["Label"].casefold() not in {"benign", "unknown"}]
    return templates.TemplateResponse(
        request, "dataset_activity.html",
        _page_context(user, "/monitoring/alerts", page_title="Dataset Alerts",
                      rows=_matching_rows(attacks, label, q), labels=labels,
                      scanned=scanned, total_labels=sum(labels.values()),
                      selected_label=label, search=q, alerts_only=True),
    )
