from .employee_identity import employee_code
from datetime import datetime, timezone
from functools import lru_cache
from hashlib import sha256

import pandas as pd

from fastapi import HTTPException

from sqlalchemy import select, func
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from .dataset_store import DATASET_PATH
from .monitoring import batches

from .risk_service import apply_alert_risk
from .risk_filters import build_risk_filters

from .models import (
    User,
    Role,
    ApprovalStatus,
    SecurityAlert,
    AlertHistory,
    AlertSource,
    AlertSeverity,
    AlertStatus
)

from .schemas import (
    SecurityAlertResponse,
    AlertHistoryResponse
)


# ==========================================
# ROLE PERMISSIONS
# ==========================================

OPERATOR_ROLES = {
    Role.SECURITY_ANALYST,
    Role.SOC_TEAM,
    Role.ADMINISTRATOR
}

SUPERVISOR_ROLES = {
    Role.SOC_TEAM,
    Role.ADMINISTRATOR
}


def require_operator(user: User):

    if user.role not in OPERATOR_ROLES:

        raise HTTPException(
            status_code=403,
            detail="Alert operation permission required."
        )


def require_supervisor(user: User):

    if user.role not in SUPERVISOR_ROLES:

        raise HTTPException(
            status_code=403,
            detail="SOC Team or Administrator access required."
        )


# ==========================================
# DEFAULT SEVERITY CLASSIFICATION
# ==========================================

def classify_severity(attack_type: str):

    normalized = attack_type.strip().lower()

    severity_mapping = {
        "ftp-bruteforce": AlertSeverity.HIGH,
        "ssh-bruteforce": AlertSeverity.HIGH
    }

    return severity_mapping.get(
        normalized,
        AlertSeverity.MEDIUM
    )


# ==========================================
# DATASET VERSION IDENTIFIER
# ==========================================

@lru_cache(maxsize=1)
def get_dataset_version():

    digest = sha256()

    with DATASET_PATH.open("rb") as file:

        for chunk in iter(
            lambda: file.read(1024 * 1024),
            b""
        ):

            digest.update(chunk)

    return digest.hexdigest()


# ==========================================
# ALERT HISTORY
# ==========================================

def add_history(
    db: Session,
    alert_id: int,
    action: str,
    performed_by: int | None,
    previous_status=None,
    new_status=None,
    previous_value=None,
    new_value=None,
    notes=None
):

    history = AlertHistory(
        alert_id=alert_id,
        action=action,
        performed_by=performed_by,
        previous_status=previous_status,
        new_status=new_status,
        previous_value=previous_value,
        new_value=new_value,
        notes=notes
    )

    db.add(history)


# ==========================================
# GET INDIVIDUAL ALERT
# ==========================================

def get_managed_alert(
    db: Session,
    alert_id: int,
    lock=False
):

    statement = select(SecurityAlert).where(
        SecurityAlert.id == alert_id
    )

    if lock:
        statement = statement.with_for_update()

    alert = db.scalar(statement)

    if not alert:

        raise HTTPException(
            status_code=404,
            detail="Alert not found."
        )

    return alert


# ==========================================
# IMPORT SELECTED HISTORICAL ALERT
# ==========================================

def import_historical_alert(
    db: Session,
    flow_id: int,
    user: User
):

    require_operator(user)

    matches = pd.DataFrame()
    for df in batches():
        matches = df.loc[df["Flow ID"] == flow_id]
        if not matches.empty:
            break

    if matches.empty:

        raise HTTPException(
            status_code=404,
            detail="Network flow not found."
        )

    row = matches.iloc[0]

    if row["Traffic Type"] != "Attack":

        raise HTTPException(
            status_code=400,
            detail="Only attack flows can be imported."
        )

    source_reference = (
        f"CIC-IDS2018:{get_dataset_version()}:{flow_id}"
    )

    existing = db.scalar(
        select(SecurityAlert).where(
            SecurityAlert.source == AlertSource.HISTORICAL,
            SecurityAlert.source_reference == source_reference
        )
    )

    if existing:
        return existing

    attack_type = str(row["Label"])

    alert = SecurityAlert(
        source=AlertSource.HISTORICAL,
        source_reference=source_reference,
        attack_type=attack_type,
        severity=classify_severity(attack_type),
        status=AlertStatus.NEW,
        protocol=str(row["Protocol"]),

        flow_duration=(
            float(row["Flow Duration"])
            if pd.notna(row["Flow Duration"])
            else None
        ),

        description=(
            f"Historical {attack_type} alert "
            f"imported from network flow {flow_id}."
        ),

         # Dataset timezone is not yet verified.
        detected_at=None,

        confidence_score=None
    )

    # ==========================================
    # MODULE 5 - AUTOMATIC RISK ASSESSMENT
    # ==========================================

    apply_alert_risk(alert)

    try:

        db.add(alert)

        db.flush()

        add_history(
            db=db,
            alert_id=alert.id,
            action="CREATED",
            performed_by=user.id,
            new_status=AlertStatus.NEW.value,
            notes="Historical attack flow imported."
        )

        db.commit()

        db.refresh(alert)

        return alert

    except IntegrityError:

        db.rollback()

        existing = db.scalar(
            select(SecurityAlert).where(
                SecurityAlert.source == AlertSource.HISTORICAL,
                SecurityAlert.source_reference == source_reference
            )
        )

        if existing:
            return existing

        raise


# ==========================================
# MANAGED ALERT STATISTICS
# ==========================================

def get_managed_alert_summary(db: Session):

    total = db.scalar(
        select(func.count(SecurityAlert.id))
    ) or 0

    status_distribution = {}

    for status in AlertStatus:

        count = db.scalar(
            select(func.count(SecurityAlert.id))
            .where(SecurityAlert.status == status)
        ) or 0

        status_distribution[status.value] = count

    severity_distribution = {}

    for severity in AlertSeverity:

        count = db.scalar(
            select(func.count(SecurityAlert.id))
            .where(SecurityAlert.severity == severity)
        ) or 0

        severity_distribution[severity.value] = count

    return {
        "total_managed_alerts": total,
        "status_distribution": status_distribution,
        "severity_distribution": severity_distribution
    }


# ==========================================
# LIST MANAGED ALERTS
# ==========================================

def get_managed_alerts(
    db: Session,
    status=None,
    severity=None,
    source=None,
    page=1,
    page_size=10,
    risk_level=None,
    priority=None,
    min_risk_score=None,
    max_risk_score=None,
    assessment_status=None
):

    filters = []

    # ==========================================
    # EXISTING ALERT FILTERS
    # ==========================================

    if status is not None:

        filters.append(
            SecurityAlert.status == status
        )

    if severity is not None:

        filters.append(
            SecurityAlert.severity == severity
        )

    if source is not None:

        filters.append(
            SecurityAlert.source == source
        )

    # ==========================================
    # MODULE 5 - SECURITY RISK FILTERS
    # ==========================================

    try:

        risk_conditions = build_risk_filters(
            risk_level=risk_level,
            priority=priority,
            min_risk_score=min_risk_score,
            max_risk_score=max_risk_score,
            assessment_status=assessment_status
        )

        filters.extend(risk_conditions)

    except ValueError as error:

        raise HTTPException(
            status_code=422,
            detail=str(error)
        )

    # ==========================================
    # COUNT MATCHING ALERTS
    # ==========================================

    total = db.scalar(
        select(func.count(SecurityAlert.id))
        .where(*filters)
    ) or 0

    # ==========================================
    # RETRIEVE PAGINATED ALERTS
    # ==========================================

    alerts = db.scalars(
        select(SecurityAlert)
        .where(*filters)
        .order_by(
            SecurityAlert.created_at.desc(),
            SecurityAlert.id.desc()
        )
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    # ==========================================
    # RETURN API RESPONSE
    # ==========================================

    return {
        "page": page,
        "page_size": page_size,
        "total_records": total,
        "total_pages": (
            total + page_size - 1
        ) // page_size,
        "records": [
            SecurityAlertResponse.model_validate(alert)
            for alert in alerts
        ]
    }

# ==========================================
# ALERT STATUS TRANSITIONS
# ==========================================

ALLOWED_TRANSITIONS = {

    AlertStatus.NEW: {
        AlertStatus.ACKNOWLEDGED
    },

    AlertStatus.ACKNOWLEDGED: {
        AlertStatus.INVESTIGATING
    },

    AlertStatus.INVESTIGATING: {
        AlertStatus.RESOLVED
    },

    AlertStatus.RESOLVED: set()
}


def update_alert_status(
    db: Session,
    alert_id: int,
    new_status: AlertStatus,
    notes: str | None,
    user: User
):

    require_operator(user)

    alert = get_managed_alert(
        db, alert_id, lock=True
    )

    previous_status = alert.status

    if new_status not in ALLOWED_TRANSITIONS[
        previous_status
    ]:

        raise HTTPException(
            status_code=409,
            detail="Invalid alert status transition."
        )

    if (
        user.role == Role.SECURITY_ANALYST
        and new_status != AlertStatus.ACKNOWLEDGED
        and alert.assigned_to != user.id
    ):

        raise HTTPException(
            status_code=403,
            detail="You can only investigate or resolve assigned alerts."
        )

    if new_status == AlertStatus.ACKNOWLEDGED:

        alert.acknowledged_by = user.id

        alert.acknowledged_at = datetime.now(
            timezone.utc
        )

    if new_status == AlertStatus.RESOLVED:

        if not notes or not notes.strip():

            raise HTTPException(
                status_code=400,
                detail="Resolution notes are required."
            )

        alert.resolved_by = user.id

        alert.resolved_at = datetime.now(
            timezone.utc
        )

        alert.resolution_notes = notes.strip()

    alert.status = new_status

    add_history(
        db=db,
        alert_id=alert.id,
        action="STATUS_UPDATED",
        performed_by=user.id,
        previous_status=previous_status.value,
        new_status=new_status.value,
        notes=notes
    )

    db.commit()

    db.refresh(alert)

    return alert


# ==========================================
# ASSIGN ALERT
# ==========================================

def assign_alert(
    db: Session,
    alert_id: int,
    assigned_to: int,
    user: User
):

    require_supervisor(user)

    alert = get_managed_alert(
        db, alert_id, lock=True
    )

    if alert.status == AlertStatus.RESOLVED:

        raise HTTPException(
            status_code=409,
            detail="Resolved alerts cannot be reassigned."
        )

    target = db.get(User, assigned_to)

    if (
        not target
        or not target.is_active
        or target.approval_status != ApprovalStatus.APPROVED
        or target.role not in {
            Role.SECURITY_ANALYST,
            Role.SOC_TEAM
        }
    ):

        raise HTTPException(
            status_code=400,
            detail="Select an active, approved analyst or SOC Team user."
        )

    previous_assignment = alert.assigned_to

    if previous_assignment == assigned_to:
        return alert

    alert.assigned_to = assigned_to

    add_history(
        db=db,
        alert_id=alert.id,
        action="ASSIGNED",
        performed_by=user.id,

        previous_value=(
            str(previous_assignment)
            if previous_assignment is not None
            else None
        ),

        new_value=str(assigned_to)
    )

    from .notification_service import notify
    notify(db, "ALERT_ASSIGNED", "Security alert assigned",
           f"Alert #{alert.id} has been assigned to you.",
           priority=alert.priority, alert=alert, assignment_only=True)
    db.commit()

    db.refresh(alert)

    return alert


# ==========================================
# UPDATE ALERT SEVERITY
# ==========================================

def update_alert_severity(
    db: Session,
    alert_id: int,
    severity: AlertSeverity,
    reason: str,
    user: User
):

    require_supervisor(user)

    alert = get_managed_alert(
        db, alert_id, lock=True
    )

    if alert.status == AlertStatus.RESOLVED:

        raise HTTPException(
            status_code=409,
            detail="Resolved alerts cannot be modified."
        )

    if not reason.strip():

        raise HTTPException(
            status_code=400,
            detail="Severity change reason is required."
        )

    previous_severity = alert.severity

    if previous_severity == severity:
        return alert

    alert.severity = severity

    add_history(
        db=db,
        alert_id=alert.id,
        action="SEVERITY_UPDATED",
        performed_by=user.id,
        previous_value=previous_severity.value,
        new_value=severity.value,
        notes=reason.strip()
    )

    db.commit()

    db.refresh(alert)

    return alert


# ==========================================
# ADD INVESTIGATION NOTES
# ==========================================

def add_alert_note(
    db: Session,
    alert_id: int,
    notes: str,
    user: User
):

    require_operator(user)

    alert = get_managed_alert(
        db, alert_id, lock=True
    )

    if alert.status == AlertStatus.RESOLVED:

        raise HTTPException(
            status_code=409,
            detail="Resolved alerts cannot be modified."
        )

    if (
        user.role == Role.SECURITY_ANALYST
        and alert.assigned_to != user.id
    ):

        raise HTTPException(
            status_code=403,
            detail="You can only add notes to assigned alerts."
        )

    if not notes.strip():

        raise HTTPException(
            status_code=400,
            detail="Investigation notes cannot be empty."
        )

    add_history(
        db=db,
        alert_id=alert.id,
        action="NOTE_ADDED",
        performed_by=user.id,
        notes=notes.strip()
    )

    db.commit()

    return {
        "message": "Investigation note added successfully."
    }


# ==========================================
# GET ALERT HISTORY
# ==========================================

def get_alert_history(
    db: Session,
    alert_id: int
):

    get_managed_alert(db, alert_id)

    history = db.scalars(
        select(AlertHistory)
        .where(AlertHistory.alert_id == alert_id)
        .order_by(
            AlertHistory.created_at.asc(),
            AlertHistory.id.asc()
        )
    ).all()

    return [
        AlertHistoryResponse.model_validate(item)
        for item in history
    ]


# ==========================================
# AVAILABLE ANALYSTS
# ==========================================

def get_available_analysts(db: Session):

    users = db.scalars(
        select(User)
        .where(
            User.is_active.is_(True),
            User.approval_status == ApprovalStatus.APPROVED,
            User.role.in_([
                Role.SECURITY_ANALYST,
                Role.SOC_TEAM
            ])
        )
        .order_by(User.full_name)
    ).all()

    return [
        {
            "id": user.id,
            "full_name": user.full_name,
            "employee_code": employee_code(user),
            "role": user.role.value
        }
        for user in users
    ]