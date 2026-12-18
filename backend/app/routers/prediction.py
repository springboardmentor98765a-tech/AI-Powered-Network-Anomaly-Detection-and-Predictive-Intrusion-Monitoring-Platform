from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_roles
from app.monitoring.db_models import CapturedPacket
from app.prediction.live_features import build_live_flows
from app.prediction.model_service import predict_flow


router = APIRouter(prefix="/prediction", tags=["Intrusion Prediction"])

view_access = require_roles(
    "administrator",
    "security_analyst",
    "team_lead",
)


@router.get("/flows")
def predict_captured_flows(
    hours: int = Query(default=1, ge=1, le=24),
    limit: int = Query(default=10000, ge=1, le=50000),
    user=Depends(view_access),
    db: Session = Depends(get_db),
):
    """
    Generate live intrusion predictions from recently captured packets.
    """

    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    packets = (
        db.query(CapturedPacket)
        .filter(CapturedPacket.captured_at >= cutoff)
        .order_by(CapturedPacket.captured_at.desc())
        .limit(limit)
        .all()
    )

    # The query retrieves the newest packets first.
    packets.reverse()

    if not packets:
        return {
            "window_hours": hours,
            "packets_analyzed": 0,
            "flows_analyzed": 0,
            "attacks_detected": 0,
            "results": [],
            "message": "No captured packets found in this time window.",
        }

    try:
        flows = build_live_flows(packets)

        results = []

        for flow in flows:
            prediction = predict_flow(flow["features"])

            probability = prediction["attack_probability"]
            risk_score = round(probability * 100, 2)

            if risk_score >= 80:
                risk_level = "Critical"
            elif risk_score >= 60:
                risk_level = "High"
            elif risk_score >= 30:
                risk_level = "Medium"
            else:
                risk_level = "Low"

            results.append({
                "source_ip": flow["src_ip"],
                "destination_ip": flow["dst_ip"],
                "transport": flow["transport"],
                "packet_count": flow["packet_count"],
                "prediction": prediction["prediction"],
                "attack_probability": probability,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "threshold": prediction["threshold"],
                "model_name": prediction["model_name"],
            })

        results.sort(
            key=lambda item: item["attack_probability"],
            reverse=True,
        )

        attacks = sum(
            item["prediction"] == "Attack"
            for item in results
        )

        return {
            "window_hours": hours,
            "packets_analyzed": len(packets),
            "flows_analyzed": len(results),
            "attacks_detected": attacks,
            "benign_flows": len(results) - attacks,
            "results": results,
            "note": (
                "Packet-size features currently use stored frame lengths "
                "as approximations of CICFlowMeter packet lengths."
            ),
        }

    except (ValueError, FileNotFoundError) as error:
        raise HTTPException(
            status_code=503,
            detail=f"Prediction service unavailable: {error}",
        ) from error