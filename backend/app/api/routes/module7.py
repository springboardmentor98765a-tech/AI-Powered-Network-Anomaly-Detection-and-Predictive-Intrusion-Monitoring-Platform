
"""Module 7 API: Multiclass AI intrusion detection."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.core.dependencies import get_current_role
from app.models.role import Role
from app.services.module7_prediction import (
    get_module7_model_info,
    predict_intrusion,
)


router = APIRouter(
    prefix="/module7",
    tags=["Module 7 - Multiclass AI Detection"],
)


def require_analyst_or_admin(
    role: Role = Depends(get_current_role),
) -> Role:
    if role.name not in {"Admin", "Analyst"}:
        raise HTTPException(
            status_code=403,
            detail="Module 7 access is restricted to Admin and Analyst.",
        )
    return role


class PredictionRequest(BaseModel):
    features: dict[str, Any]


class BatchPredictionRequest(BaseModel):
    records: list[dict[str, Any]] = Field(
        min_length=1,
        max_length=100,
    )


@router.get("/model-info")
def module7_model_info(
    _: Role = Depends(require_analyst_or_admin),
):
    try:
        return get_module7_model_info()

    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
        ) from exc

    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Unable to load Module 7 model: {exc}",
        ) from exc


@router.post("/predict")
def module7_prediction(
    request: PredictionRequest,
    _: Role = Depends(require_analyst_or_admin),
):
    try:
        return predict_intrusion(request.features)

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
        ) from exc

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Module 7 prediction failed: {exc}",
        ) from exc


@router.post("/predict/batch")
def module7_batch_prediction(
    request: BatchPredictionRequest,
    _: Role = Depends(require_analyst_or_admin),
):
    results = []

    for index, record in enumerate(request.records):
        try:
            prediction = predict_intrusion(record)
            results.append({
                "record_number": index + 1,
                "status": "success",
                "prediction": prediction,
            })

        except ValueError as exc:
            results.append({
                "record_number": index + 1,
                "status": "failed",
                "error": str(exc),
            })

        except FileNotFoundError as exc:
            raise HTTPException(
                status_code=503,
                detail=str(exc),
            ) from exc

        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=f"Batch prediction failed: {exc}",
            ) from exc

    return {
        "total_records": len(results),
        "successful_predictions": sum(
            item["status"] == "success" for item in results
        ),
        "failed_predictions": sum(
            item["status"] == "failed" for item in results
        ),
        "results": results,
    }
