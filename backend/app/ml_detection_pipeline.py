# ==========================================
# NETSHIELD AI - ML DETECTION PIPELINE
# ==========================================

from sqlalchemy.orm import Session

from .models import AlertSource

from .ml.prediction_engine import predict_network_flow

from .ml_alert_service import create_ml_alert


def process_network_flow(
    db: Session,
    features: dict,
    source_reference: str,
    source: AlertSource,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    asset_criticality: str = "UNKNOWN"
):

    # Execute actual ML prediction

    prediction = predict_network_flow(features)

    # Extract network flow information

    destination_port = features.get("Dst Port")

    protocol = features.get("Protocol")

    flow_duration = features.get("Flow Duration")

    # Generate operational security alert if required

    alert_result = create_ml_alert(
        db=db,
        prediction=prediction,
        source_reference=source_reference,
        source=source,
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=(
            int(destination_port)
            if destination_port is not None
            else None
        ),
        protocol=(
            str(int(protocol))
            if protocol is not None
            else None
        ),
        flow_duration=(
            float(flow_duration)
            if flow_duration is not None
            else None
        ),
        asset_criticality=asset_criticality
    )

    return {
        "pipeline_version": "1.0.0",
        "source": source.value,
        "source_reference": source_reference,
        "prediction": prediction,
        "alert": alert_result
    }