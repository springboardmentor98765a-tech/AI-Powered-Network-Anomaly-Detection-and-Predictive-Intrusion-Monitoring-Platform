from functools import lru_cache

from .dataset_store import filter_dataset

from .monitoring import (
    get_monitoring_flows,
    generate_monitoring_csv
)


# ==========================================
# ALERT SUMMARY
# ==========================================

@lru_cache(maxsize=1)
def get_alert_summary():

    attacks = filter_dataset(
        traffic_type="attack"
    )

    attack_counts = (
        attacks["Label"].value_counts()
    )

    protocol_counts = (
        attacks["Protocol"].value_counts()
    )

    return {

        "source": "CIC-IDS2018",

        "mode": "historical",

        "total_attack_flows": len(attacks),

        "attack_categories": len(attack_counts),

        "attack_distribution": [
            {
                "attack_type": str(name),
                "count": int(count)
            }
            for name, count in attack_counts.items()
        ],

        "protocol_distribution": [
            {
                "protocol": str(protocol),
                "count": int(count)
            }
            for protocol, count in protocol_counts.items()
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