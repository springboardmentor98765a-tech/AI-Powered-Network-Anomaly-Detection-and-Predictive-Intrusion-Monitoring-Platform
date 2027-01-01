from .monitoring import get_monitoring_summary


# ==========================================
# NETWORK ANALYSIS SUMMARY
# ==========================================

def get_analysis_summary():

    summary = get_monitoring_summary()

    total = summary["total_flows"]

    normal = summary["normal_flows"]

    attacks = summary["attack_flows"]

    unknown = summary.get("unknown_flows", 0)

    attack_percentage = (
        round((attacks / total) * 100, 2)
        if total else 0
    )

    normal_percentage = (
        round((normal / total) * 100, 2)
        if total else 0
    )

    unknown_percentage = (
        round((unknown / total) * 100, 2)
        if total else 0
    )

    attack_distribution = (
        summary["attack_distribution"]
    )

    dominant_attack = max(
        attack_distribution,
        key=lambda item: item["value"],
        default=None
    )

    return {

        "source": "CIC-IDS2018",

        "mode": "historical",

        "total_analyzed_flows": total,

        "normal_flows": normal,

        "attack_flows": attacks,

        "unknown_flows": unknown,

        "attack_percentage": attack_percentage,

        "normal_percentage": normal_percentage,

        "unknown_percentage": unknown_percentage,

        "attack_categories": len(
            attack_distribution
        ),

        "dominant_attack": dominant_attack,

        "attack_distribution": attack_distribution,

        "protocol_distribution": (
            summary["protocol_distribution"]
        ),

        "dataset_start": summary["dataset_start"],

        "dataset_end": summary["dataset_end"],

        "ml_model_status": "Experimental inference available separately",

        "model_accuracy": None,

        "predicted_intrusions": None
    }