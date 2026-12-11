from sqlalchemy import select, or_
from .models import (User, Role, ApprovalStatus, SecurityNotification,
                     NotificationPreference)

DEFAULTS = dict(threat_alerts=True, escalations=True,
                incident_updates=True, minimum_priority="P2")
RANK = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}


def preferences(db, user_id):
    row = db.get(NotificationPreference, user_id)
    return {key: getattr(row, key) if row else value
            for key, value in DEFAULTS.items()}


def notify(db, event_type, title, message, priority=None,
           alert=None, incident=None, assignment_only=False):
    assigned = incident.assigned_to if incident is not None else (
        alert.assigned_to if alert is not None else None)
    scope = User.role.in_([Role.SOC_TEAM, Role.ADMINISTRATOR])
    if assigned is not None:
        assignee = (User.id == assigned) & User.role.in_([
            Role.SECURITY_ANALYST, Role.SOC_TEAM, Role.ADMINISTRATOR])
        scope = assignee if assignment_only else or_(scope, assignee)
    elif assignment_only:
        return
    users = db.scalars(select(User).where(
        User.is_active.is_(True), User.approval_status == ApprovalStatus.APPROVED,
        scope)).all()
    category = ("escalations" if event_type.endswith("ESCALATED") else
                "threat_alerts" if event_type == "THREAT_ALERT" else "incident_updates")
    for user in users:
        pref = preferences(db, user.id)
        if not pref[category]:
            continue
        if category != "incident_updates" and RANK.get(priority, 5) > RANK[pref["minimum_priority"]]:
            continue
        db.add(SecurityNotification(user_id=user.id, event_type=event_type,
            title=title, message=message, priority=priority,
            alert_id=alert.id if alert is not None else None,
            incident_id=incident.id if incident is not None else None))


def notify_alert(db, alert, escalated=False):
    # Legacy alerts have no tenant owner. Broadcast only in a single-organization deployment.
    users = db.scalars(select(User).where(User.is_active.is_(True), User.approval_status == ApprovalStatus.APPROVED)).all()
    organizations = {u.organization_name for u in users}
    single_org = len(organizations) == 1 and None not in organizations and "" not in organizations
    category = "escalations" if escalated else "threat_alerts"
    for user in users:
        if not single_org and user.role != Role.ADMINISTRATOR:
            continue
        pref = preferences(db, user.id)
        if not pref[category] or RANK.get(alert.priority, 5) > RANK[pref["minimum_priority"]]:
            continue
        detailed = user.role == Role.ADMINISTRATOR or (single_org and user.role == Role.SOC_TEAM)
        db.add(SecurityNotification(user_id=user.id, event_type="ALERT_ESCALATED" if escalated else "THREAT_ALERT", title="Threat priority escalated" if escalated else "New threat alert", message=(f"Alert #{alert.id}: {alert.attack_type}; risk {alert.risk_score}." if detailed else "A security threat requires authorized review."), priority=alert.priority, alert_id=alert.id if detailed else None))


def notify_incident(db, incident, event_type):
    notify(db, event_type, event_type.replace("_", " ").title(),
           f"Incident #{incident.id}: {incident.status.value}; priority {incident.priority or 'UNASSESSED'}.",
           incident.priority, incident=incident,
           assignment_only=event_type == "INCIDENT_ASSIGNED")
