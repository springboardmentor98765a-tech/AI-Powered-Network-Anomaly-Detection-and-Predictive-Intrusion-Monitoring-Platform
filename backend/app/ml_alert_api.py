import logging

from fastapi import HTTPException

from sqlalchemy.orm import Session

from .models import AlertSource

from .ml_alert_schemas import MLAlertDetectionRequest

from .ml_detection_pipeline import process_network_flow


logger = logging.getLogger(__name__)


def execute_ml_alert_detection(
    db: Session,
    request: MLAlertDetectionRequest
):

    try:

        result = process_network_flow(
            db=db,

            features=request.features,

            source_reference=(
                f"ML-HISTORICAL:{request.source_reference}"
            ),

            source=AlertSource.HISTORICAL,

            source_ip=(
                str(request.source_ip)
                if request.source_ip is not None
                else None
            ),

            destination_ip=(
                str(request.destination_ip)
                if request.destination_ip is not None
                else None
            )
        )

        db.commit()

        return result

    except (ValueError, KeyError) as error:

        db.rollback()

        raise HTTPException(
            status_code=422,
            detail=f"Invalid detection request: {str(error)}"
        )

    except Exception:

        db.rollback()

        logger.exception("ML threat detection failed.")

        raise HTTPException(
            status_code=500,
            detail="Threat detection could not be completed."
        )