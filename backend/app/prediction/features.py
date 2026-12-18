"""
The feature specification for Module 4.

CIC-IDS-2018 describes every network FLOW with about 80 numbers made by a tool called
CICFlowMeter. NetShield only stores packet METADATA (time, size, ports, TCP flags),
so the model may only use features that we can also compute from our own packets.
This file is the single list of those features, so training and live prediction can
never disagree about what a feature means.
"""
import re
from typing import Dict, List, Optional, Tuple


def norm(name: str) -> str:
    """'Tot Fwd Pkts', ' tot_fwd_pkts' and 'TOT FWD PKTS' all become 'totfwdpkts'."""
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def _f(name: str, group: str, meaning: str, *aliases: str) -> dict:
    # Different releases of the dataset spell the same column differently, so each
    # feature lists its alternative spellings.
    return {"name": name, "group": group, "meaning": meaning, "aliases": [name, *aliases]}


# Features that can be computed from stored packet metadata. Forward = the side that sent the
# first packet of the flow (the initiator); backward = the reply direction.
LIVE_FEATURES: List[dict] = [
    _f("Dst Port", "identity", "Destination port of the flow (for example 22 = SSH, 21 = FTP)", "Destination Port"),
    _f("Protocol", "identity", "IP protocol number (6 = TCP, 17 = UDP, 1 = ICMP)"),
    _f("Flow Duration", "timing", "Time from the first to the last packet of the flow (microseconds)"),
    _f("Tot Fwd Pkts", "volume", "Packets sent by the initiator", "Total Fwd Packets"),
    _f("Tot Bwd Pkts", "volume", "Packets sent back by the other side", "Total Backward Packets"),
    _f("TotLen Fwd Pkts", "volume", "Total bytes sent by the initiator", "Total Length of Fwd Packets"),
    _f("TotLen Bwd Pkts", "volume", "Total bytes sent back", "Total Length of Bwd Packets"),
    _f("Fwd Pkt Len Max", "size", "Largest packet sent by the initiator", "Fwd Packet Length Max"),
    _f("Fwd Pkt Len Min", "size", "Smallest packet sent by the initiator", "Fwd Packet Length Min"),
    _f("Fwd Pkt Len Mean", "size", "Average size of packets sent by the initiator", "Fwd Packet Length Mean"),
    _f("Fwd Pkt Len Std", "size", "Variation in forward packet sizes", "Fwd Packet Length Std"),
    _f("Bwd Pkt Len Max", "size", "Largest reply packet", "Bwd Packet Length Max"),
    _f("Bwd Pkt Len Min", "size", "Smallest reply packet", "Bwd Packet Length Min"),
    _f("Bwd Pkt Len Mean", "size", "Average size of reply packets", "Bwd Packet Length Mean"),
    _f("Bwd Pkt Len Std", "size", "Variation in reply packet sizes", "Bwd Packet Length Std"),
    _f("Flow Byts/s", "rate", "Bytes per second over the whole flow", "Flow Bytes/s"),
    _f("Flow Pkts/s", "rate", "Packets per second over the whole flow", "Flow Packets/s"),
    _f("Flow IAT Mean", "timing", "Average gap between packets in the flow (microseconds)"),
    _f("Flow IAT Std", "timing", "Variation of the gap between packets"),
    _f("Flow IAT Max", "timing", "Longest gap between two packets"),
    _f("Flow IAT Min", "timing", "Shortest gap between two packets"),
    _f("Fwd IAT Tot", "timing", "Total time between forward packets", "Fwd IAT Total"),
    _f("Fwd IAT Mean", "timing", "Average gap between forward packets"),
    _f("Fwd IAT Std", "timing", "Variation of forward gaps"),
    _f("Fwd IAT Max", "timing", "Longest forward gap"),
    _f("Fwd IAT Min", "timing", "Shortest forward gap"),
    _f("Bwd IAT Tot", "timing", "Total time between reply packets", "Bwd IAT Total"),
    _f("Bwd IAT Mean", "timing", "Average gap between reply packets"),
    _f("Bwd IAT Std", "timing", "Variation of reply gaps"),
    _f("Bwd IAT Max", "timing", "Longest reply gap"),
    _f("Bwd IAT Min", "timing", "Shortest reply gap"),
    _f("Fwd Pkts/s", "rate", "Forward packets per second", "Fwd Packets/s"),
    _f("Bwd Pkts/s", "rate", "Reply packets per second", "Bwd Packets/s"),
    _f("Pkt Len Min", "size", "Smallest packet in the flow", "Min Packet Length"),
    _f("Pkt Len Max", "size", "Largest packet in the flow", "Max Packet Length"),
    _f("Pkt Len Mean", "size", "Average packet size in the flow", "Packet Length Mean"),
    _f("Pkt Len Std", "size", "Variation of packet size", "Packet Length Std"),
    _f("Pkt Len Var", "size", "Variance of packet size", "Packet Length Variance"),
    _f("FIN Flag Cnt", "flags", "Packets with the FIN flag (connection closing)", "FIN Flag Count"),
    _f("SYN Flag Cnt", "flags", "Packets with the SYN flag (connection opening)", "SYN Flag Count"),
    _f("RST Flag Cnt", "flags", "Packets with the RST flag (connection reset or refused)", "RST Flag Count"),
    _f("PSH Flag Cnt", "flags", "Packets with the PSH flag (data pushed immediately)", "PSH Flag Count"),
    _f("ACK Flag Cnt", "flags", "Packets with the ACK flag", "ACK Flag Count"),
    _f("URG Flag Cnt", "flags", "Packets with the URG flag", "URG Flag Count"),
    _f("Down/Up Ratio", "volume", "Reply packets divided by forward packets"),
    _f("Pkt Size Avg", "size", "Average packet size", "Average Packet Size"),
    _f("Fwd Seg Size Avg", "size", "Average forward segment size", "Avg Fwd Segment Size"),
    _f("Bwd Seg Size Avg", "size", "Average reply segment size", "Avg Bwd Segment Size"),
]

# Dataset columns we deliberately do NOT use, and why. Showing this list in the app is part of
# being honest about what the model can see.
NOT_LIVE_FEATURES: List[Tuple[str, str, List[str]]] = [
    ("Init Fwd Win Byts", "TCP window size is not stored in packet metadata",
     ["Init Fwd Win Byts", "Init_Win_bytes_forward"]),
    ("Init Bwd Win Byts", "TCP window size is not stored in packet metadata",
     ["Init Bwd Win Byts", "Init_Win_bytes_backward"]),
    ("Fwd Header Len", "Header lengths are not stored", ["Fwd Header Len", "Fwd Header Length"]),
    ("Bwd Header Len", "Header lengths are not stored", ["Bwd Header Len", "Bwd Header Length"]),
    ("Fwd Act Data Pkts", "Needs payload sizes per packet", ["Fwd Act Data Pkts", "act_data_pkt_fwd"]),
    ("Fwd Seg Size Min", "Needs TCP header sizes", ["Fwd Seg Size Min", "min_seg_size_forward"]),
    ("Active / Idle statistics", "CICFlowMeter-specific timeouts",
     ["Active Mean", "Active Std", "Active Max", "Active Min", "Idle Mean", "Idle Std", "Idle Max", "Idle Min"]),
    ("Subflow and bulk statistics", "CICFlowMeter-specific counters",
     ["Subflow Fwd Pkts", "Subflow Fwd Byts", "Subflow Bwd Pkts", "Subflow Bwd Byts",
      "Fwd Byts/b Avg", "Fwd Pkts/b Avg", "Fwd Blk Rate Avg", "Bwd Byts/b Avg", "Bwd Pkts/b Avg", "Bwd Blk Rate Avg"]),
    ("Directional PSH / URG flags and CWE/ECE", "Not stored per direction",
     ["Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags", "CWE Flag Count", "ECE Flag Cnt"]),
]

# Columns that identify a particular flow or machine. A model that sees them can simply memorise
# the attacker's address or the time of the attack, which would inflate accuracy dishonestly.
IDENTIFIER_NORMS = {
    "flowid", "srcip", "sourceip", "dstip", "destinationip", "srcport", "sourceport",
    "timestamp", "unnamed0", "id",
}

LABEL_NORM = "label"


def feature_names() -> List[str]:
    return [f["name"] for f in LIVE_FEATURES]


def find_label_column(columns) -> Optional[str]:
    for col in columns:
        if norm(col) == LABEL_NORM:
            return col
    return None


def match_columns(columns) -> Tuple[Dict[str, str], List[str]]:
    """
    Returns (matched, missing):
      matched = {canonical feature name: the column name as written in the CSV}
      missing = canonical names with no matching column
    """
    by_norm: Dict[str, str] = {}
    for col in columns:
        by_norm.setdefault(norm(col), col)

    matched: Dict[str, str] = {}
    missing: List[str] = []
    for feature in LIVE_FEATURES:
        found = next((by_norm[norm(a)] for a in feature["aliases"] if norm(a) in by_norm), None)
        if found is None:
            missing.append(feature["name"])
        else:
            matched[feature["name"]] = found
    return matched, missing


def not_live_present(columns) -> List[dict]:
    """Which of the deliberately-unused dataset columns exist in this CSV."""
    present = {norm(c) for c in columns}
    result = []
    for name, reason, aliases in NOT_LIVE_FEATURES:
        hits = [a for a in aliases if norm(a) in present]
        if hits:
            result.append({"name": name, "reason": reason, "columns_found": len(hits)})
    return result


def identifier_columns(columns) -> List[str]:
    return [c for c in columns if norm(c) in IDENTIFIER_NORMS]