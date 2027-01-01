from functools import lru_cache

from .monitoring import batches
from collections import Counter

from .monitoring import (
    get_monitoring_flows,
    generate_monitoring_csv
)


# ==========================================
# ALERT SUMMARY
# ==========================================

@lru_cache(maxsize=1)
def get_alert_summary():

    total = 0
    attack_counts, protocol_counts = Counter(), Counter()
    for attacks in batches(traffic_type="attack"):
        total += len(attacks)
        attack_counts.update(attacks["Label"].value_counts().to_dict())
        protocol_counts.update(attacks["Protocol"].value_counts().to_dict())

    return {

        "source": "CIC-IDS2018",

        "mode": "historical",

        "total_attack_flows": total,

        "attack_categories": len(attack_counts),

        "attack_distribution": [
            {
                "attack_type": str(name),
                "count": int(count)
            }
            for name, count in attack_counts.most_common()
        ],

        "protocol_distribution": [
            {
                "protocol": str(protocol),
                "count": int(count)
            }
            for protocol, count in protocol_counts.most_common()
        ]
    }


# ==========================================
# ALERT RECORDS
# ==========================================

@lru_cache(maxsize=128)
def get_alert_records(
    page=1,
    page_size=25,
    protocol=None,
    label=None
):

    return get_monitoring_flows(
        page=page,
        page_size=page_size,
        protocol=protocol,
        label=label,
        traffic_type="attack"
    )


# ==========================================
# EXPORT ALERT RECORDS
# ==========================================

def export_alert_records(
    protocol=None,
    label=None
):

    return generate_monitoring_csv(
        protocol=protocol,
        label=label,
        traffic_type="attack"
    )