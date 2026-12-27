from typing import Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, User
from app.schemas.milestone3 import ReportGenerateRequest
from app.services.report_service import (
    build_security_report,
    export_report_csv,
    export_report_pdf,
)
from app.utils.permissions import any_authenticated_role

router = APIRouter(
    prefix="/api/reports",
    tags=["Security Reports"],
)


@router.get("")
def get_report(
    days: int = Query(default=30, ge=1, le=365),
    attack_category: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    return build_security_report(db, days=days, attack_category=attack_category)


@router.post("/generate")
def generate_report(
    data: ReportGenerateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(any_authenticated_role),
):
    report = build_security_report(
        db, days=data.days, attack_category=data.attack_category
    )
    db.add(
        AuditLog(
            actor_user_id=current_user.id,
            action="SECURITY_REPORT_GENERATED",
            target_type="REPORT",
            status="SUCCESS",
            details={"format": data.format, "days": data.days},
        )
    )
    db.commit()

    if data.format == "csv":
        csv_bytes = export_report_csv(report)
        return Response(
            content=csv_bytes,
            media_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="netshield_security_report.csv"'
            },
        )
    if data.format == "pdf":
        pdf_bytes = export_report_pdf(report)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": 'attachment; filename="netshield_security_report.pdf"'
            },
        )
    return report
