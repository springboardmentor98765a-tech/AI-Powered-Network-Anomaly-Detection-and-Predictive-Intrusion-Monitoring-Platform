"""PDF incident reports and CSV exports for NetShield AI."""

import csv

from datetime import datetime, timezone
from io import BytesIO, StringIO
from xml.sax.saxutils import escape

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle,
)
from reportlab.lib.units import mm

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
)

from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import require_roles
from app.models import User

from app.alerts.db_models import (
    Alert,
    Incident,
    IncidentActivity,
    IncidentComment,
)


router = APIRouter(
    prefix="/reports",
    tags=["Security Reports"],
)


view_access = require_roles(
    "administrator",
    "security_analyst",
    "team_lead",
)


def _date(value):
    return value.isoformat() if value else ""


def _sla_status(incident):

    if incident.status in ("Resolved", "Closed"):

        if (
            not incident.response_due_at
            or not incident.resolution_due_at
        ):
            return "Completed (Not Measured)"

    if (
        not incident.response_due_at
        or not incident.resolution_due_at
    ):
        return "Not Configured"

    now = datetime.now(timezone.utc)

    def utc(value):

        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)

        return value.astimezone(timezone.utc)

    response_due = utc(incident.response_due_at)
    resolution_due = utc(incident.resolution_due_at)

    first_response = (
        utc(incident.first_response_at)
        if incident.first_response_at
        else None
    )

    resolved_at = (
        utc(incident.resolved_at)
        if incident.resolved_at
        else None
    )

    response_breached = (
        first_response is None
        and now > response_due
    ) or (
        first_response is not None
        and first_response > response_due
    )

    resolution_breached = (
        resolved_at is None
        and now > resolution_due
    ) or (
        resolved_at is not None
        and resolved_at > resolution_due
    )

    if response_breached or resolution_breached:
        return "Breached"

    if incident.status in ("Resolved", "Closed"):
        return "Completed"

    active_deadline = (
        resolution_due
        if first_response
        else response_due
    )

    total = (
        resolution_due - response_due
    ).total_seconds()

    remaining = (
        active_deadline - now
    ).total_seconds()

    if total > 0 and remaining <= total * 0.20:
        return "At Risk"

    return "Within SLA"


def _csv_response(filename, headers, rows):

    output = StringIO()

    writer = csv.writer(output)

    writer.writerow(headers)
    writer.writerows(rows)

    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{filename}"'
            )
        },
    )


# ---------------------------------------------------------
# EXPORT ALERTS AS CSV
# ---------------------------------------------------------

@router.get("/alerts.csv")
def export_alerts_csv(
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):

    alerts = (
        db.query(Alert)
        .order_by(Alert.created_at.desc())
        .all()
    )

    rows = [
        [
            alert.id,
            alert.title,
            alert.source_ip or "",
            alert.destination_ip or "",
            alert.protocol or "",
            alert.attack_probability,
            alert.risk_score,
            alert.severity,
            alert.status,
            alert.description or "",
            _date(alert.created_at),
            _date(alert.updated_at),
        ]
        for alert in alerts
    ]

    return _csv_response(
        "netshield_alerts.csv",
        [
            "id",
            "title",
            "source_ip",
            "destination_ip",
            "protocol",
            "attack_probability",
            "risk_score",
            "severity",
            "status",
            "description",
            "created_at",
            "updated_at",
        ],
        rows,
    )


# ---------------------------------------------------------
# EXPORT INCIDENTS AS CSV
# ---------------------------------------------------------

@router.get("/incidents.csv")
def export_incidents_csv(
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):

    results = (
        db.query(
            Incident,
            Alert.severity,
            User.name,
        )
        .join(
            Alert,
            Incident.alert_id == Alert.id,
        )
        .outerjoin(
            User,
            Incident.assigned_to == User.id,
        )
        .order_by(Incident.created_at.desc())
        .all()
    )

    rows = [
        [
            incident.id,
            incident.alert_id,
            incident.title,
            severity,
            incident.status,
            incident.assigned_to or "",
            assignee_name or "",
            incident.investigation_notes or "",
            incident.resolution_notes or "",
            _date(incident.response_due_at),
            _date(incident.resolution_due_at),
            _date(incident.first_response_at),
            _date(incident.resolved_at),
            _sla_status(incident),
            _date(incident.created_at),
            _date(incident.updated_at),
        ]
        for incident, severity, assignee_name in results
    ]

    return _csv_response(
        "netshield_incidents.csv",
        [
            "id",
            "alert_id",
            "title",
            "severity",
            "status",
            "assigned_to",
            "assigned_analyst",
            "investigation_notes",
            "resolution_notes",
            "response_due_at",
            "resolution_due_at",
            "first_response_at",
            "resolved_at",
            "sla_status",
            "created_at",
            "updated_at",
        ],
        rows,
    )


# ---------------------------------------------------------
# DOWNLOAD INDIVIDUAL INCIDENT REPORT AS PDF
# ---------------------------------------------------------

@router.get("/incidents/{incident_id}/pdf")
def download_incident_pdf(
    incident_id: int,
    user: User = Depends(view_access),
    db: Session = Depends(get_db),
):

    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id)
        .first()
    )

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found",
        )

    alert = (
        db.query(Alert)
        .filter(Alert.id == incident.alert_id)
        .first()
    )

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Related alert not found",
        )

    assignee = None

    if incident.assigned_to:

        assignee = (
            db.query(User)
            .filter(User.id == incident.assigned_to)
            .first()
        )

    comments = (
        db.query(IncidentComment)
        .filter(
            IncidentComment.incident_id == incident.id
        )
        .order_by(IncidentComment.created_at.asc())
        .all()
    )

    activities = (
        db.query(IncidentActivity)
        .filter(
            IncidentActivity.incident_id == incident.id
        )
        .order_by(IncidentActivity.created_at.asc())
        .all()
    )

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            alignment=TA_CENTER,
            textColor=colors.HexColor("#17365D"),
            spaceAfter=12,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SmallCell",
            parent=styles["BodyText"],
            fontSize=8,
            leading=10,
        )
    )

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=17 * mm,
        leftMargin=17 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm,
        title=f"NetShield AI Incident Report #{incident.id}",
    )

    story = [
        Paragraph(
            "NetShield AI — Security Incident Report",
            styles["ReportTitle"],
        ),
        Paragraph(
            (
                "Generated: "
                + escape(
                    datetime.now(timezone.utc).strftime(
                        "%Y-%m-%d %H:%M UTC"
                    )
                )
            ),
            styles["Normal"],
        ),
        Spacer(1, 8),
    ]

    def add_section(title, data):

        story.append(
            Paragraph(
                escape(title),
                styles["Heading2"],
            )
        )

        table_data = []

        for label, value in data:

            safe_value = escape(
                str(value if value not in (None, "") else "—")
            )

            table_data.append(
                [
                    Paragraph(
                        f"<b>{escape(label)}</b>",
                        styles["SmallCell"],
                    ),
                    Paragraph(
                        safe_value.replace("\n", "<br/>"),
                        styles["SmallCell"],
                    ),
                ]
            )

        table = Table(
            table_data,
            colWidths=[43 * mm, 130 * mm],
        )

        table.setStyle(
            TableStyle(
                [
                    (
                        "BACKGROUND",
                        (0, 0),
                        (0, -1),
                        colors.HexColor("#EAF0F7"),
                    ),
                    (
                        "GRID",
                        (0, 0),
                        (-1, -1),
                        0.35,
                        colors.HexColor("#B8C4D1"),
                    ),
                    (
                        "VALIGN",
                        (0, 0),
                        (-1, -1),
                        "TOP",
                    ),
                    (
                        "LEFTPADDING",
                        (0, 0),
                        (-1, -1),
                        7,
                    ),
                    (
                        "RIGHTPADDING",
                        (0, 0),
                        (-1, -1),
                        7,
                    ),
                    (
                        "TOPPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                    (
                        "BOTTOMPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                ]
            )
        )

        story.extend(
            [
                table,
                Spacer(1, 10),
            ]
        )

    # Incident information
    add_section(
        "Incident Details",
        [
            ("Incident ID", incident.id),
            ("Title", incident.title),
            ("Description", incident.description),
            ("Severity", alert.severity),
            ("Status", incident.status),
            (
                "Assigned analyst",
                assignee.name if assignee else "Unassigned",
            ),
            ("Created", _date(incident.created_at)),
            ("Last updated", _date(incident.updated_at)),
        ],
    )

    # Related alert information
    add_section(
        "Related Alert",
        [
            ("Alert ID", alert.id),
            ("Source IP", alert.source_ip),
            ("Destination IP", alert.destination_ip),
            ("Protocol", alert.protocol),
            ("Attack probability", alert.attack_probability),
            ("Risk score", alert.risk_score),
            ("Alert status", alert.status),
            ("Alert description", alert.description),
        ],
    )

    # SLA information
    add_section(
        "SLA Performance",
        [
            ("SLA status", _sla_status(incident)),
            ("Response due", _date(incident.response_due_at)),
            ("Resolution due", _date(incident.resolution_due_at)),
            ("First response", _date(incident.first_response_at)),
            ("Resolved at", _date(incident.resolved_at)),
        ],
    )

    # Investigation notes
    add_section(
        "Investigation and Resolution",
        [
            (
                "Investigation notes",
                incident.investigation_notes,
            ),
            (
                "Resolution notes",
                incident.resolution_notes,
            ),
        ],
    )

    # Comments
    story.append(
        Paragraph(
            "Investigation Comments",
            styles["Heading2"],
        )
    )

    if comments:

        for comment in comments:

            story.append(
                KeepTogether(
                    [
                        Paragraph(
                            escape(comment.comment).replace(
                                "\n",
                                "<br/>",
                            ),
                            styles["BodyText"],
                        ),
                        Paragraph(
                            escape(_date(comment.created_at)),
                            styles["SmallCell"],
                        ),
                        Spacer(1, 6),
                    ]
                )
            )

    else:

        story.append(
            Paragraph(
                "No comments recorded.",
                styles["BodyText"],
            )
        )

    # Activity timeline
    story.append(Spacer(1, 8))

    story.append(
        Paragraph(
            "Activity Timeline",
            styles["Heading2"],
        )
    )

    if activities:

        activity_rows = [
            ["Date", "Action", "Details"]
        ]

        for activity in activities:

            activity_rows.append(
                [
                    Paragraph(
                        escape(_date(activity.created_at)),
                        styles["SmallCell"],
                    ),
                    Paragraph(
                        escape(activity.action),
                        styles["SmallCell"],
                    ),
                    Paragraph(
                        escape(
                            activity.details or "—"
                        ).replace("\n", "<br/>"),
                        styles["SmallCell"],
                    ),
                ]
            )

        activity_table = Table(
            activity_rows,
            colWidths=[
                40 * mm,
                38 * mm,
                95 * mm,
            ],
            repeatRows=1,
        )

        activity_table.setStyle(
            TableStyle(
                [
                    (
                        "BACKGROUND",
                        (0, 0),
                        (-1, 0),
                        colors.HexColor("#17365D"),
                    ),
                    (
                        "TEXTCOLOR",
                        (0, 0),
                        (-1, 0),
                        colors.white,
                    ),
                    (
                        "GRID",
                        (0, 0),
                        (-1, -1),
                        0.35,
                        colors.HexColor("#B8C4D1"),
                    ),
                    (
                        "VALIGN",
                        (0, 0),
                        (-1, -1),
                        "TOP",
                    ),
                    (
                        "LEFTPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                    (
                        "RIGHTPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                    (
                        "TOPPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                    (
                        "BOTTOMPADDING",
                        (0, 0),
                        (-1, -1),
                        5,
                    ),
                ]
            )
        )

        story.append(activity_table)

    else:

        story.append(
            Paragraph(
                "No activity recorded.",
                styles["BodyText"],
            )
        )

    document.build(story)

    buffer.seek(0)

    return StreamingResponse(
        buffer,
        media_type="application/pdf",
        headers={
            "Content-Disposition": (
                f'attachment; filename="incident_{incident.id}_report.pdf"'
            )
        },
    )