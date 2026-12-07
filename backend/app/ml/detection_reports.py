import csv
import io

from datetime import datetime, timezone

from fastapi.responses import StreamingResponse


def generate_detection_report(records):

    output = io.StringIO()

    fieldnames = [
        "flow_id",
        "timestamp",
        "actual_label",
        "predicted_class",
        "confidence",
        "is_anomaly",
        "anomaly_score",
        "classification",
        "attack_probability",
        "risk_score",
        "risk_level",
        "requires_review"
    ]

    writer = csv.DictWriter(
        output,
        fieldnames=fieldnames,
        extrasaction="ignore"
    )

    writer.writeheader()

    writer.writerows(records)

    filename = (
        "NetShield_AI_Detection_Report_"
        + datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        + ".csv"
    )

    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={
            "Content-Disposition":
                f'attachment; filename="{filename}"'
        }
    )