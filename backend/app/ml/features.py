# ==========================================
# NETSHIELD AI - ML FEATURE CONFIGURATION
# ==========================================

FEATURE_COLUMNS = [
    "Dst Port",
    "Protocol",
    "Flow Duration",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "Fwd Pkt Len Max",
    "Bwd Pkt Len Max",
    "SYN Flag Cnt",
    "RST Flag Cnt",
    "ACK Flag Cnt",
    "Fwd Pkt Len Mean",
    "Bwd Pkt Len Mean",
    "Fwd Pkt Len Std",
    "Bwd Pkt Len Std",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min"
]

TARGET_COLUMN = "Label"

RANDOM_STATE = 42

TEST_SIZE = 0.20

MAX_TRAINING_RECORDS = 200_000