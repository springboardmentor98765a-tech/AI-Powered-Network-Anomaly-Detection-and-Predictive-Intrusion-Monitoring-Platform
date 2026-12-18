
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.database import get_db
from app.dependencies import require_roles
from app.models import User, Role
from app.alerts.db_models import (
    Alert,
    Incident,
    SecurityNotification,
    IncidentActivity,
)
from app.alerts.schemas import IncidentUpdate, IncidentCommentCreate
from app.alerts.alert_service import generate_alerts
from app.alerts.incident_service import create_incident, update_incident
from app.alerts.incident_comment_service import (
    create_incident_comment,
    get_incident_comments,
)
from app.alerts.activity_service import (
    log_incident_activity,
    get_incident_activity,
)

router = APIRouter(
    prefix="/alerts",
    tags=["Alert Management"]
)


# ==========================================
# REQUEST SCHEMAS
# ==========================================

class NotificationCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    message: str = Field(..., min_length=1, max_length=5000)


class IncidentAssign(BaseModel):
    assigned_to: int = Field(..., gt=0)


# ==========================================
# ROLE ACCESS
# ==========================================

view_access = require_roles(
    "administrator",
    "security_analyst",
    "team_lead"
)

generate_access = require_roles(
    "administrator",
    "security_analyst"
)

admin_access = require_roles("administrator")


# ==========================================
# SLA STATUS CALCULATION
# ==========================================

def as_utc(value):
    if value is None:
        return None

    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def calculate_sla_status(incident):
    if incident.status in ["Resolved", "Closed"]:
        if not incident.response_due_at or not incident.resolution_due_at:
            return "Completed (Not Measured)"

    if not incident.response_due_at or not incident.resolution_due_at:
        return "Not Configured"

    now = datetime.now(timezone.utc)

    response_due = as_utc(incident.response_due_at)
    resolution_due = as_utc(incident.resolution_due_at)

    first_response = (
        as_utc(incident.first_response_at)
        if incident.first_response_at
        else None
    )

    resolved_at = (
        as_utc(incident.resolved_at)
        if incident.resolved_at
        else None
    )

    response_breached = (
        (first_response is None and now > response_due)
        or (first_response is not None and first_response > response_due)
    )

    resolution_breached = (
        (resolved_at is None and now > resolution_due)
        or (resolved_at is not None and resolved_at > resolution_due)
    )

    if response_breached or resolution_breached:
        return "Breached"

    if incident.status in ["Resolved", "Closed"]:
        return "Completed"

    active_deadline = (
        resolution_due if first_response else response_due
    )

    total_duration = (
        resolution_due - response_due
    ).total_seconds()

    remaining_duration = (
        active_deadline - now
    ).total_seconds()

    if total_duration > 0 and remaining_duration <= total_duration * 0.20:
        return "At Risk"

    return "Within SLA"


# ==========================================
# SERIALIZATION HELPERS
# ==========================================

def serialize_alert(alert):
    return {
        "id": alert.id,
        "source_ip": alert.source_ip,
        "destination_ip": alert.destination_ip,
        "protocol": alert.protocol,
        "attack_probability": alert.attack_probability,
        "risk_score": alert.risk_score,
        "severity": alert.severity,
        "status": alert.status,
        "title": alert.title,
        "description": alert.description,
        "created_at": alert.created_at,
        "updated_at": alert.updated_at
    }


def serialize_incident(incident, severity=None):
    return {
        "id": incident.id,
        "alert_id": incident.alert_id,
        "title": incident.title,
        "description": incident.description,
        "severity": severity,
        "assigned_to": incident.assigned_to,
        "status": incident.status,
        "investigation_notes": incident.investigation_notes,
        "resolution_notes": incident.resolution_notes,
        "response_due_at": incident.response_due_at,
        "resolution_due_at": incident.resolution_due_at,
        "first_response_at": incident.first_response_at,
        "resolved_at": incident.resolved_at,
        "sla_status": calculate_sla_status(incident),
        "created_at": incident.created_at,
        "updated_at": incident.updated_at
    }


def serialize_notification(notification):
    return {
        "id": notification.id,
        "alert_id": notification.alert_id,
        "title": notification.title,
        "message": notification.message,
        "is_read": notification.is_read,
        "created_at": notification.created_at
    }


# ==========================================
# HELPER: SEND NOTIFICATION TO ACTIVE USERS
# ==========================================

def broadcast_notification(db, title, message):
    active_users = (
        db.query(User)
        .filter(func.lower(User.status) == "active")
        .all()
    )

    notifications = []

    for recipient in active_users:
        notification = SecurityNotification(
            user_id=recipient.id,
            alert_id=None,
            title=title,
            message=message,
            is_read=False
        )

        notifications.append(notification)

    db.add_all(notifications)
    db.commit()

    return len(notifications)


# ==========================================
# 1. GENERATE ALERTS AND NOTIFY USERS
# ==========================================

@router.post("/generate")
def generate_security_alerts(
    hours: int = Query(1, ge=1),
    limit: int = Query(10000, ge=1, le=50000),
    user: User = Depends(generate_access),
    db: Session = Depends(get_db)
):
    try:
        result = generate_alerts(
            db=db,
            hours=hours,
            limit=limit
        )

        created_alert_ids = result.get("created_alert_ids", [])
        notifications_created = 0

        is_admin = any(
            role.role_name == "administrator"
            for role in user.roles
        )

        if is_admin and created_alert_ids:
            new_alerts = (
                db.query(Alert)
                .filter(Alert.id.in_(created_alert_ids))
                .all()
            )

            active_users = (
                db.query(User)
                .filter(func.lower(User.status) == "active")
                .all()
            )

            for alert in new_alerts:
                for recipient in active_users:
                    notification = SecurityNotification(
                        user_id=recipient.id,
                        alert_id=alert.id,
                        title=alert.title,
                        message=(
                            f"{alert.severity} security alert detected. "
                            f"Source IP: {alert.source_ip}, "
                            f"Destination IP: {alert.destination_ip}, "
                            f"Risk score: {alert.risk_score}."
                        ),
                        is_read=False
                    )

                    db.add(notification)
                    notifications_created += 1

            db.commit()

        return {
            "message": "Alert generation completed successfully",
            "result": result,
            "notifications_created": notifications_created
        }

    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Alert generation failed: {str(e)}"
        )


# ==========================================
# 2. ADMIN: SEND TEST NOTIFICATION
# ==========================================

@router.post("/notifications/test")
def send_test_notification(
    user: User = Depends(admin_access),
    db: Session = Depends(get_db)
):
    try:
        count = broadcast_notification(
            db=db,
            title="Test Notification",
            message=(
                "This is a test notification from the NetShield AI "
                "administrator. Your notification system is working."
            )
        )

        return {
            "message": "Test notification sent successfully",
            "notifications_sent": count
        }

    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Could not send test notification: {str(e)}"
        )


# ==========================================
# 3. ADMIN: SEND CUSTOM NOTIFICATION
# ==========================================

@router.post("/notifications/broadcast")
def send_admin_notification(
    data: NotificationCreate,
    user: User = Depends(admin_access),
    db: Session = Depends(get_db)
):
    title = data.title.strip()
    message = data.message.strip()

    if not title or not message:
        raise HTTPException(
            status_code=400,
            detail="Notification title and message cannot be empty"
        )

    try:
        count = broadcast_notification(
            db=db,
            title=title,
            message=message
        )

        return {
            "message": "Notification broadcast successfully",
            "notifications_sent": count
        }

    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Could not send notification: {str(e)}"
        )


# ==========================================
# 4. GET MY NOTIFICATIONS
# ==========================================

@router.get("/notifications")
def get_my_notifications(
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    notifications = (
        db.query(SecurityNotification)
        .filter(SecurityNotification.user_id == user.id)
        .order_by(SecurityNotification.created_at.desc())
        .limit(100)
        .all()
    )

    unread_count = (
        db.query(SecurityNotification)
        .filter(
            SecurityNotification.user_id == user.id,
            SecurityNotification.is_read.is_(False)
        )
        .count()
    )

    return {
        "notifications": [
            serialize_notification(item)
            for item in notifications
        ],
        "unread_count": unread_count
    }


# ==========================================
# 5. GET UNREAD NOTIFICATION COUNT
# ==========================================

@router.get("/notifications/unread-count")
def get_unread_notification_count(
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    count = (
        db.query(SecurityNotification)
        .filter(
            SecurityNotification.user_id == user.id,
            SecurityNotification.is_read.is_(False)
        )
        .count()
    )

    return {
        "unread_count": count
    }


# ==========================================
# 6. MARK ONE NOTIFICATION AS READ
# ==========================================

@router.patch("/notifications/{notification_id}/read")
def mark_notification_as_read(
    notification_id: int,
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    notification = (
        db.query(SecurityNotification)
        .filter(
            SecurityNotification.id == notification_id,
            SecurityNotification.user_id == user.id
        )
        .first()
    )

    if not notification:
        raise HTTPException(
            status_code=404,
            detail="Notification not found"
        )

    notification.is_read = True

    try:
        db.commit()
        db.refresh(notification)

        return {
            "message": "Notification marked as read",
            "notification": serialize_notification(notification)
        }

    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Could not update notification: {str(e)}"
        )


# ==========================================
# 7. MARK ALL NOTIFICATIONS AS READ
# ==========================================

@router.patch("/notifications/read-all")
def mark_all_notifications_as_read(
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    try:
        db.query(SecurityNotification).filter(
            SecurityNotification.user_id == user.id,
            SecurityNotification.is_read.is_(False)
        ).update(
            {"is_read": True},
            synchronize_session=False
        )

        db.commit()

        return {
            "message": "All notifications marked as read"
        }

    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Could not update notifications: {str(e)}"
        )


# ==========================================
# 8. ALERT SUMMARY
# ==========================================

@router.get("/summary")
def get_alert_summary(
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    return {
        "total_alerts": db.query(Alert).count(),
        "critical_alerts": db.query(Alert).filter(
            Alert.severity == "Critical"
        ).count(),
        "high_alerts": db.query(Alert).filter(
            Alert.severity == "High"
        ).count(),
        "medium_alerts": db.query(Alert).filter(
            Alert.severity == "Medium"
        ).count(),
        "low_alerts": db.query(Alert).filter(
            Alert.severity == "Low"
        ).count(),
        "new_alerts": db.query(Alert).filter(
            Alert.status == "New"
        ).count(),
        "acknowledged_alerts": db.query(Alert).filter(
            Alert.status == "Acknowledged"
        ).count(),
        "resolved_alerts": db.query(Alert).filter(
            Alert.status == "Resolved"
        ).count()
    }


# ==========================================
# 9. GET ALL INCIDENTS WITH SLA
# ==========================================

@router.get("/incidents")
def get_all_incidents(
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    results = (
        db.query(Incident, Alert.severity)
        .join(Alert, Incident.alert_id == Alert.id)
        .order_by(Incident.created_at.desc())
        .all()
    )

    return [
        serialize_incident(incident, severity)
        for incident, severity in results
    ]


@router.get("/incidents/my-assigned")
def get_my_assigned_incidents(
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    """Return only incidents assigned to the authenticated user."""
    results = (
        db.query(Incident, Alert.severity)
        .join(Alert, Incident.alert_id == Alert.id)
        .filter(Incident.assigned_to == user.id)
        .order_by(Incident.created_at.desc())
        .all()
    )

    return [
        serialize_incident(incident, severity)
        for incident, severity in results
    ]


# ==========================================
# 10. GET INCIDENT ASSIGNEES
# ==========================================

@router.get("/assignees")
def get_incident_assignees(
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    eligible_roles = [
        "security_analyst",
        "team_lead"
    ]

    users = (
        db.query(User)
        .join(User.roles)
        .filter(
            func.lower(User.status) == "active",
            Role.role_name.in_(eligible_roles)
        )
        .distinct()
        .order_by(User.name)
        .all()
    )

    return [
        {
            "id": person.id,
            "name": person.name,
            "username": person.username
        }
        for person in users
    ]


# ==========================================
# 11. ASSIGN / REASSIGN INCIDENT (ADMIN ONLY)
# ==========================================

@router.post("/incidents/{incident_id}/assign")
def assign_incident(
    incident_id: int,
    data: IncidentAssign,
    user: User = Depends(admin_access),
    db: Session = Depends(get_db)
):
    incident = db.query(Incident).filter(
        Incident.id == incident_id
    ).first()

    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    assignee = db.query(User).filter(
        User.id == data.assigned_to,
        func.lower(User.status) == "active"
    ).first()

    if not assignee:
        raise HTTPException(
            status_code=400,
            detail="Selected user does not exist or is inactive"
        )

    assignee_roles = {
        role.role_name.lower()
        for role in assignee.roles
        if role.role_name
    }
    if not assignee_roles.intersection({"security_analyst", "team_lead"}):
        raise HTTPException(
            status_code=400,
            detail="Only active Security Analysts and Team Leads can receive assignments"
        )

    previous_assignee_id = incident.assigned_to
    if previous_assignee_id == assignee.id:
        alert = db.query(Alert).filter(Alert.id == incident.alert_id).first()
        return {
            "message": "Incident is already assigned to this user",
            "incident": serialize_incident(
                incident, alert.severity if alert else None
            )
        }

    previous_assignee = None
    if previous_assignee_id is not None:
        previous_assignee = db.query(User).filter(
            User.id == previous_assignee_id
        ).first()

    try:
        incident.assigned_to = assignee.id

        if previous_assignee:
            action = "Incident Reassigned"
            details = (
                f"Incident reassigned from {previous_assignee.name} "
                f"to {assignee.name}."
            )
        else:
            action = "Incident Assigned"
            details = f"Incident assigned to {assignee.name}."

        db.add(IncidentActivity(
            incident_id=incident.id,
            user_id=user.id,
            action=action,
            details=details
        ))
        db.add(SecurityNotification(
            user_id=assignee.id,
            alert_id=incident.alert_id,
            title="New Incident Assigned",
            message=f"You have been assigned incident #{incident.id}: {incident.title}.",
            is_read=False
        ))

        if previous_assignee:
            db.add(SecurityNotification(
                user_id=previous_assignee.id,
                alert_id=incident.alert_id,
                title="Incident Reassigned",
                message=(
                    f"Incident #{incident.id}: {incident.title} "
                    f"has been reassigned to {assignee.name}."
                ),
                is_read=False
            ))

        db.commit()
        db.refresh(incident)
        alert = db.query(Alert).filter(Alert.id == incident.alert_id).first()
        return {
            "message": "Incident assigned successfully",
            "incident": serialize_incident(
                incident, alert.severity if alert else None
            )
        }
    except Exception:
        db.rollback()
        raise


# ==========================================
# 12. UPDATE INCIDENT AND TRACK ACTIVITY
# ==========================================

@router.patch("/incidents/{incident_id}")
def update_existing_incident(
    incident_id: int,
    data: IncidentUpdate,
    user: User = Depends(generate_access),
    db: Session = Depends(get_db)
):
    updates = data.model_dump(exclude_unset=True)

    is_admin = any(
        role.role_name and role.role_name.lower() == "administrator"
        for role in user.roles
    )
    if "assigned_to" in updates and not is_admin:
        raise HTTPException(
            status_code=403,
            detail="Only administrators can assign incidents"
        )

    incident = db.query(Incident).filter(
        Incident.id == incident_id
    ).first()

    if not incident:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    if not is_admin and incident.assigned_to != user.id:
        raise HTTPException(
            status_code=403,
            detail="You can update only incidents assigned to you"
        )

    previous_values = {
        "assigned_to": incident.assigned_to,
        "status": incident.status,
        "investigation_notes": incident.investigation_notes,
        "resolution_notes": incident.resolution_notes
    }

    try:
        updated_incident, update_message = update_incident(
            db,
            incident_id,
            updates
        )

        if updated_incident is None:
            raise HTTPException(
                status_code=400,
                detail=update_message
            )

        incident = updated_incident

        if (
            "assigned_to" in updates
            and previous_values["assigned_to"] != incident.assigned_to
        ):
            log_incident_activity(
                db,
                incident_id,
                user.id,
                "Assignment Updated",
                f"Assignee changed from {previous_values['assigned_to']} "
                f"to {incident.assigned_to}."
            )

        if (
            "status" in updates
            and previous_values["status"] != incident.status
        ):
            log_incident_activity(
                db,
                incident_id,
                user.id,
                "Status Updated",
                f"Status changed from {previous_values['status']} "
                f"to {incident.status}."
            )

        if (
            "investigation_notes" in updates
            and previous_values["investigation_notes"]
            != incident.investigation_notes
        ):
            log_incident_activity(
                db,
                incident_id,
                user.id,
                "Investigation Notes Updated",
                "Investigation notes were updated."
            )

        if (
            "resolution_notes" in updates
            and previous_values["resolution_notes"]
            != incident.resolution_notes
        ):
            log_incident_activity(
                db,
                incident_id,
                user.id,
                "Resolution Notes Updated",
                "Resolution notes were updated."
            )

        alert = db.query(Alert).filter(
            Alert.id == incident.alert_id
        ).first()

        return {
            "message": update_message,
            "incident": serialize_incident(
                incident,
                alert.severity if alert else None
            )
        }

    except HTTPException:
        raise

    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Incident update failed: {str(e)}"
        )


# ==========================================
# 12. ADD INCIDENT COMMENT AND TRACK ACTIVITY
# ==========================================

@router.post("/incidents/{incident_id}/comments")
def add_incident_comment(
    incident_id: int,
    data: IncidentCommentCreate,
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    try:
        result = create_incident_comment(
            db=db,
            incident_id=incident_id,
            user_id=user.id,
            comment=data.comment
        )

        if result is None:
            raise HTTPException(
                status_code=404,
                detail="Incident not found"
            )

        log_incident_activity(
            db,
            incident_id,
            user.id,
            "Comment Added",
            "An investigation comment was added."
        )

        return {
            "message": "Comment added successfully",
            "comment": result
        }

    except ValueError as e:
        raise HTTPException(
            status_code=400,
            detail=str(e)
        )

    except HTTPException:
        raise

    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Could not add comment: {str(e)}"
        )


# ==========================================
# 13. GET INCIDENT COMMENTS
# ==========================================

@router.get("/incidents/{incident_id}/comments")
def get_comments_for_incident(
    incident_id: int,
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    comments = get_incident_comments(
        db=db,
        incident_id=incident_id
    )

    if comments is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    return comments


# ==========================================
# 14. GET INCIDENT ACTIVITY TIMELINE
# ==========================================

@router.get("/incidents/{incident_id}/activity")
def get_activity_for_incident(
    incident_id: int,
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    activities = get_incident_activity(
        db=db,
        incident_id=incident_id
    )

    if activities is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found"
        )

    return activities


# ==========================================
# 15. CREATE INCIDENT FROM ALERT
# ==========================================

@router.post("/{alert_id}/incident")
def create_alert_incident(
    alert_id: int,
    user: User = Depends(generate_access),
    db: Session = Depends(get_db)
):
    alert = db.query(Alert).filter(
        Alert.id == alert_id
    ).first()

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    existing_incident = db.query(Incident).filter(
        Incident.alert_id == alert_id
    ).first()

    try:
        incident, create_message = create_incident(
            db,
            alert_id
        )

        if incident is None:
            raise HTTPException(
                status_code=400,
                detail=create_message
            )

        if existing_incident is None:
            log_incident_activity(
                db,
                incident.id,
                user.id,
                "Incident Created",
                f"Incident created from alert #{alert_id}."
            )

        return {
            "message": create_message,
            "incident": serialize_incident(
                incident,
                alert.severity
            )
        }

    except HTTPException:
        raise

    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Incident creation failed: {str(e)}"
        )


# ==========================================
# 16. UPDATE ALERT STATUS
# ==========================================

@router.patch("/{alert_id}/status")
def update_alert_status(
    alert_id: int,
    status: str = Query(...),
    user: User = Depends(generate_access),
    db: Session = Depends(get_db)
):
    allowed_statuses = [
        "New",
        "Acknowledged",
        "Resolved"
    ]

    if status not in allowed_statuses:
        raise HTTPException(
            status_code=400,
            detail="Invalid alert status"
        )

    alert = db.query(Alert).filter(
        Alert.id == alert_id
    ).first()

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    alert.status = status

    try:
        db.commit()
        db.refresh(alert)

        return {
            "message": "Alert status updated successfully",
            "alert": serialize_alert(alert)
        }

    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail=f"Alert status update failed: {str(e)}"
        )


# ==========================================
# 17. GET ALL ALERTS
# ==========================================

@router.get("/")
def get_all_alerts(
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    alerts = (
        db.query(Alert)
        .order_by(Alert.created_at.desc())
        .all()
    )

    return [
        serialize_alert(alert)
        for alert in alerts
    ]


# ==========================================
# 18. GET SINGLE ALERT
# ==========================================

@router.get("/{alert_id}")
def get_alert_by_id(
    alert_id: int,
    user: User = Depends(view_access),
    db: Session = Depends(get_db)
):
    alert = db.query(Alert).filter(
        Alert.id == alert_id
    ).first()

    if not alert:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    return serialize_alert(alert)
