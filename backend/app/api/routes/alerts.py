"""Module 5: persistent alert triage, incident workflow and notifications."""
from datetime import datetime, timezone, timedelta
from uuid import uuid4
import hashlib, json
from fastapi import APIRouter, Depends, HTTPException, Query, BackgroundTasks, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from app.db.database import get_db, SessionLocal
from app.core.dependencies import get_current_user, get_current_role
from app.models import User, Role, Alert, Incident, IncidentNote, Notification, NotificationPreference, IncidentEvent
from app.services.alert_notifications import send_email

router = APIRouter(prefix="/alerts", tags=["Module 5 - Alert Management"])
incident_router = APIRouter(prefix="/incidents", tags=["Module 5 - Incident Management"])
notification_router = APIRouter(prefix="/notifications", tags=["Module 5 - Notifications"])

class IngestRequest(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    description: str = Field(min_length=3, max_length=4000)
    category: str = Field(default="Network threat", max_length=80)
    risk_score: float = Field(ge=0, le=100)
    source_ip: str | None = None
    destination_ip: str | None = None
    evidence: list[str] = Field(default_factory=list, max_length=30)

class UpdateAlert(BaseModel):
    assigned_to: int | None = None
    status: str | None = None

class NoteRequest(BaseModel):
    note: str = Field(min_length=2, max_length=3000)

class IncidentUpdate(BaseModel):
    status: str | None = None
    assigned_to: int | None = None
    resolution_summary: str | None = Field(default=None, max_length=4000)

class PreferencesUpdate(BaseModel):
    sound_enabled: bool = True
    email_enabled: bool = True
    digest_enabled: bool = False

class Hub:
    clients: set = set()
    async def publish(self, payload):
        dead=[]
        for ws in list(self.clients):
            try: await ws.send_json(payload)
            except Exception: dead.append(ws)
        for ws in dead: self.clients.discard(ws)

hub=Hub()
ALLOWED_STATUS={"New","Acknowledged","Under Investigation","Escalated","Resolved","Closed"}

def severity_for(score):
    return "Critical" if score >= 75 else "High" if score >= 50 else "Medium"

def _event(db, incident_id, user_id, action, details=None):
    db.add(IncidentEvent(incident_id=incident_id,user_id=user_id,action=action,details=details))

def _alert_dict(a, db):
    assigned=db.get(User,a.assigned_to) if a.assigned_to else None
    inc=db.scalar(select(Incident).where(Incident.alert_id==a.id))
    return {"id":a.id,"title":a.title,"description":a.description,"category":a.category,"severity":a.severity,"risk_score":a.risk_score,"source_ip":a.source_ip,"destination_ip":a.destination_ip,"evidence":a.evidence or [],"status":a.status,"assigned_to":a.assigned_to,"assigned_name":assigned.full_name if assigned else None,"occurrences":a.occurrences,"created_at":a.created_at.isoformat() if a.created_at else None,"updated_at":a.updated_at.isoformat() if a.updated_at else None,"last_seen":a.last_seen.isoformat() if a.last_seen else None,"incident_id":inc.id if inc else None}

def _notify(db, alert, users):
    for user in users:
        pref=db.get(NotificationPreference,user.id)
        db.add(Notification(user_id=user.id,alert_id=alert.id,title=f"{alert.severity} security alert",message=alert.title,severity=alert.severity))
        if pref is None or pref.email_enabled:
            # Email is sent in a background task only when SMTP is configured.
            pass

def _least_loaded_analyst(db):
    analysts=db.scalars(select(User).where(User.role_id==2,User.is_active.is_(True))).all()
    if not analysts: return None
    counts={u.id: db.scalar(select(func.count(Alert.id)).where(Alert.assigned_to==u.id,Alert.status.notin_(["Resolved","Closed"]))) or 0 for u in analysts}
    return min(analysts,key=lambda u:(counts[u.id],u.id)).id

def _can_view_alert(user, alert):
    return user.role_id in (1,3) or alert.assigned_to in (None,user.id)

@router.get("")
def list_alerts(severity: str|None=None,status: str|None=None,limit:int=Query(100,ge=1,le=500),db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    q=select(Alert).order_by(Alert.last_seen.desc()).limit(limit)
    if severity: q=q.where(Alert.severity==severity)
    if status: q=q.where(Alert.status==status)
    rows=db.scalars(q).all()
    return [_alert_dict(a,db) for a in rows if user.role_id in (1,3) or a.assigned_to in (None,user.id)]

@router.get("/analytics")
def analytics(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    rows=db.scalars(select(Alert)).all(); rows=[a for a in rows if user.role_id in (1,3) or a.assigned_to in (None,user.id)]
    return {"total":len(rows),"critical":sum(a.severity=="Critical" for a in rows),"high":sum(a.severity=="High" for a in rows),"medium":sum(a.severity=="Medium" for a in rows),"open":sum(a.status not in ("Resolved","Closed") for a in rows),"resolved":sum(a.status in ("Resolved","Closed") for a in rows)}

@router.get("/assignees")
def alert_assignees(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    if user.role_id != 1: raise HTTPException(403,"Admin access required")
    users=db.scalars(select(User).where(User.role_id==2,User.is_active.is_(True)).order_by(User.full_name)).all()
    return [{"id":u.id,"full_name":u.full_name,"email":u.email} for u in users]

@router.get("/{alert_id}")
def get_alert(alert_id:str,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    alert=db.get(Alert,alert_id)
    if not alert: raise HTTPException(404,"Alert not found")
    if user.role_id==2 and alert.assigned_to not in (None,user.id): raise HTTPException(403,"This alert is assigned to another analyst")
    return _alert_dict(alert,db)

@router.post("/ingest")
async def ingest_alert(payload:IngestRequest,background_tasks:BackgroundTasks,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    if user.role_id not in (1,2): raise HTTPException(403,"Only Admin and Analyst can create alerts")
    sev=severity_for(payload.risk_score)
    seed="|".join([payload.category.lower(),payload.source_ip or "-",payload.destination_ip or "-"])
    fingerprint=hashlib.sha256(seed.encode()).hexdigest()
    alert=db.scalar(select(Alert).where(Alert.fingerprint==fingerprint))
    now=datetime.now(timezone.utc)
    is_new=alert is None
    if is_new:
        assigned=_least_loaded_analyst(db)
        alert=Alert(id=str(uuid4()),fingerprint=fingerprint,title=payload.title,description=payload.description,category=payload.category,severity=sev,risk_score=payload.risk_score,source_ip=payload.source_ip,destination_ip=payload.destination_ip,evidence=payload.evidence,status="New",assigned_to=assigned,occurrences=1)
        db.add(alert); db.flush()
        inc=Incident(id=str(uuid4()),alert_id=alert.id,status="New",assigned_to=assigned); db.add(inc)
        db.flush(); _event(db,inc.id,user.id,"Alert created",f"{sev} alert automatically assigned to analyst #{assigned}" if assigned else f"{sev} alert created; no active analyst available")
    else:
        last_seen=alert.last_seen
        if last_seen and last_seen.tzinfo is None:
            last_seen=last_seen.replace(tzinfo=timezone.utc)
        if not last_seen or (now-last_seen).total_seconds() >= 60:
            alert.occurrences+=1
            alert.last_seen=now
        if payload.risk_score> alert.risk_score:
            old_severity=alert.severity
            alert.risk_score=payload.risk_score; alert.severity=sev; alert.title=payload.title
            if old_severity != sev and sev == "Critical":
                inc=db.scalar(select(Incident).where(Incident.alert_id==alert.id))
                if inc:
                    inc.status="Escalated"; alert.status="Escalated"
                    _event(db,inc.id,user.id,"Dynamic risk escalation",f"Risk increased from {old_severity} to Critical ({payload.risk_score:.1f}/100)")
                for recipient in db.scalars(select(User).where(User.role_id.in_([1,2]),User.is_active.is_(True))).all():
                    db.add(Notification(user_id=recipient.id,alert_id=alert.id,title="Alert dynamically escalated",message=payload.title,severity="Critical"))
        alert.description=payload.description
        alert.evidence=list(dict.fromkeys((alert.evidence or [])+payload.evidence))[-30:]
    users=db.scalars(select(User).where(User.role_id.in_([1,2]),User.is_active.is_(True))).all()
    if is_new:
        for recipient in users:
            db.add(Notification(user_id=recipient.id,alert_id=alert.id,title=f"{sev} security alert",message=payload.title,severity=sev))
    db.commit(); db.refresh(alert)
    if is_new and alert.assigned_to:
        assigned_user=db.get(User,alert.assigned_to)
        pref=db.get(NotificationPreference,assigned_user.id) if assigned_user else None
        if assigned_user and (pref is None or pref.email_enabled) and sev in ("High", "Critical"):
            email_body = f"{payload.title}\n\n{payload.description}\nRisk score: {payload.risk_score}/100\nSource: {payload.source_ip or 'Unknown'}\nDestination: {payload.destination_ip or 'Unknown'}"
            background_tasks.add_task(send_email, assigned_user.email, f"[{sev}] NetShield security alert", email_body)
    result=_alert_dict(alert,db)
    await hub.publish({"type":"alert_created" if is_new else "alert_updated","alert":result})
    return result

@router.patch("/{alert_id}/acknowledge")
async def acknowledge(alert_id:str,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    a=db.get(Alert,alert_id)
    if not a: raise HTTPException(404,"Alert not found")
    if user.role_id==3: raise HTTPException(403,"Viewer access is read-only")
    if user.role_id==2 and a.assigned_to not in (None,user.id): raise HTTPException(403,"This alert is assigned to another analyst")
    a.status="Acknowledged"; a.acknowledged_at=datetime.now(timezone.utc)
    inc=db.scalar(select(Incident).where(Incident.alert_id==a.id))
    if inc:
        inc.status="Acknowledged"
        if user.role_id == 2:
            inc.assigned_to=user.id
        _event(db,inc.id,user.id,"Acknowledged",f"{user.full_name} acknowledged the alert")
    if user.role_id == 2:
        a.assigned_to=user.id
    db.commit(); await hub.publish({"type":"alert_updated","alert":_alert_dict(a,db)})
    return _alert_dict(a,db)

@router.patch("/{alert_id}/escalate")
async def escalate(alert_id:str,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    a=db.get(Alert,alert_id)
    if not a: raise HTTPException(404,"Alert not found")
    if user.role_id not in (1,2): raise HTTPException(403,"Viewer access is read-only")
    if user.role_id==2 and a.assigned_to not in (None,user.id): raise HTTPException(403,"Only the assigned analyst can escalate")
    a.severity="Critical"; a.risk_score=max(75,a.risk_score); a.status="Escalated"
    inc=db.scalar(select(Incident).where(Incident.alert_id==a.id));
    if inc:
        inc.status="Escalated"; _event(db,inc.id,user.id,"Escalated","Severity raised to Critical")
    db.add(Notification(user_id=user.id,alert_id=a.id,title="Alert escalated",message=a.title,severity="Critical")); db.commit()
    await hub.publish({"type":"alert_updated","alert":_alert_dict(a,db)})
    return _alert_dict(a,db)

@router.patch("/{alert_id}")
async def update_alert(alert_id:str,payload:UpdateAlert,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    a=db.get(Alert,alert_id)
    if not a: raise HTTPException(404,"Alert not found")
    if user.role_id not in (1,2): raise HTTPException(403,"Viewer access is read-only")
    if user.role_id==2 and a.assigned_to not in (None,user.id): raise HTTPException(403,"Only the assigned analyst can update this alert")
    if payload.assigned_to is not None:
        if user.role_id!=1: raise HTTPException(403,"Only Admin can reassign alerts")
        target=db.get(User,payload.assigned_to)
        if not target or target.role_id!=2 or not target.is_active: raise HTTPException(422,"Select an active Security Analyst")
        a.assigned_to=target.id
        inc=db.scalar(select(Incident).where(Incident.alert_id==a.id))
        if inc:
            inc.assigned_to=target.id; _event(db,inc.id,user.id,"Reassigned",f"Assigned to analyst #{target.id}")
    if payload.status:
        if payload.status not in ALLOWED_STATUS: raise HTTPException(422,"Invalid alert status")
        a.status=payload.status
        inc=db.scalar(select(Incident).where(Incident.alert_id==a.id))
        if inc:
            inc.status=payload.status; _event(db,inc.id,user.id,"Status changed",f"Status set to {payload.status}")
        if payload.status in ("Resolved","Closed") and inc: inc.resolved_at=datetime.now(timezone.utc)
    db.commit(); await hub.publish({"type":"alert_updated","alert":_alert_dict(a,db)})
    return _alert_dict(a,db)

@incident_router.get("")
def list_incidents(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    # Incident management is restricted to Admin and Security Analyst roles.
    # Viewers can still read the safe alert summary, but cannot enumerate case records.
    if user.role_id not in (1, 2):
        raise HTTPException(403, "Incident management is available to Admins and Security Analysts only")
    incs=db.scalars(select(Incident).order_by(Incident.updated_at.desc())).all(); out=[]
    for inc in incs:
        a=db.get(Alert,inc.alert_id)
        if not a or (user.role_id==2 and a.assigned_to not in (None,user.id)): continue
        notes=db.scalars(select(IncidentNote).where(IncidentNote.incident_id==inc.id).order_by(IncidentNote.created_at.asc())).all()
        events=db.scalars(select(IncidentEvent).where(IncidentEvent.incident_id==inc.id).order_by(IncidentEvent.created_at.asc())).all()
        out.append({"id":inc.id,"alert_id":inc.alert_id,"status":inc.status,"assigned_to":inc.assigned_to,"resolution_summary":inc.resolution_summary,"created_at":inc.created_at.isoformat() if inc.created_at else None,"notes":[{"id":n.id,"note":n.note,"user_id":n.user_id,"created_at":n.created_at.isoformat() if n.created_at else None} for n in notes],"events":[{"id":e.id,"action":e.action,"details":e.details,"user_id":e.user_id,"created_at":e.created_at.isoformat() if e.created_at else None} for e in events],"alert":_alert_dict(a,db)})
    return out

@incident_router.patch("/{incident_id}")
async def update_incident(incident_id:str,payload:IncidentUpdate,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    inc=db.get(Incident,incident_id)
    if not inc: raise HTTPException(404,"Incident not found")
    if user.role_id==3: raise HTTPException(403,"Viewer access is read-only")
    a=db.get(Alert,inc.alert_id)
    if user.role_id==2 and a.assigned_to not in (None,user.id): raise HTTPException(403,"Incident is assigned to another analyst")
    if payload.status:
        if payload.status not in ALLOWED_STATUS: raise HTTPException(422,"Invalid incident status")
        inc.status=payload.status; a.status=payload.status
        _event(db,inc.id,user.id,"Status changed",f"Status set to {payload.status}")
        if payload.status in ("Resolved","Closed"): inc.resolved_at=datetime.now(timezone.utc)
    if payload.assigned_to is not None:
        if user.role_id!=1: raise HTTPException(403,"Only Admin can reassign incidents")
        target=db.get(User,payload.assigned_to)
        if not target or target.role_id!=2 or not target.is_active: raise HTTPException(422,"Select an active Security Analyst")
        inc.assigned_to=target.id; a.assigned_to=target.id
        _event(db,inc.id,user.id,"Reassigned",f"Assigned to analyst #{target.id}")
    if payload.resolution_summary is not None:
        inc.resolution_summary=payload.resolution_summary.strip()
        _event(db,inc.id,user.id,"Resolution updated","Resolution summary was updated")
    db.commit(); await hub.publish({"type":"incident_updated","incident_id":inc.id})
    return {"id":inc.id,"alert_id":inc.alert_id,"status":inc.status,"assigned_to":inc.assigned_to,"resolution_summary":inc.resolution_summary}

@incident_router.post("/{incident_id}/notes")
def add_note(incident_id:str,payload:NoteRequest,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    inc=db.get(Incident,incident_id)
    if not inc: raise HTTPException(404,"Incident not found")
    a=db.get(Alert,inc.alert_id)
    if user.role_id==3: raise HTTPException(403,"Viewer access is read-only")
    if user.role_id==2 and a.assigned_to not in (None,user.id): raise HTTPException(403,"Incident is assigned to another analyst")
    n=IncidentNote(incident_id=inc.id,user_id=user.id,note=payload.note.strip()); db.add(n)
    _event(db,inc.id,user.id,"Investigation note",payload.note.strip()[:500]); db.commit(); db.refresh(n)
    return {"id":n.id,"note":n.note,"user_id":n.user_id,"created_at":n.created_at.isoformat() if n.created_at else None}

@notification_router.get("")
def list_notifications(limit:int=Query(50,ge=1,le=200),db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    rows=db.scalars(select(Notification).where(Notification.user_id==user.id).order_by(Notification.created_at.desc()).limit(limit)).all()
    return [{"id":n.id,"alert_id":n.alert_id,"title":n.title,"message":n.message,"severity":n.severity,"channel":n.channel,"is_read":n.is_read,"created_at":n.created_at.isoformat() if n.created_at else None} for n in rows]

@notification_router.patch("/{notification_id}/read")
def mark_read(notification_id:int,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    n=db.get(Notification,notification_id)
    if not n or n.user_id!=user.id: raise HTTPException(404,"Notification not found")
    n.is_read=True; db.commit(); return {"id":n.id,"is_read":True}

@notification_router.get("/preferences")
def get_preferences(db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    p=db.get(NotificationPreference,user.id)
    return {"sound_enabled":p.sound_enabled if p else True,"email_enabled":p.email_enabled if p else True,"digest_enabled":p.digest_enabled if p else False,"sms_available":False,"push_available":False}

@notification_router.patch("/preferences")
def set_preferences(payload:PreferencesUpdate,db:Session=Depends(get_db),user:User=Depends(get_current_user)):
    p=db.get(NotificationPreference,user.id)
    if not p: p=NotificationPreference(user_id=user.id); db.add(p)
    p.sound_enabled=payload.sound_enabled; p.email_enabled=payload.email_enabled; p.digest_enabled=payload.digest_enabled; db.commit()
    return {"sound_enabled":p.sound_enabled,"email_enabled":p.email_enabled,"digest_enabled":p.digest_enabled,"sms_available":False,"push_available":False}

@router.websocket("/ws")
async def alerts_websocket(ws:WebSocket,token:str):
    from app.core.security import decode_access_token
    from app.db.database import SessionLocal
    payload=decode_access_token(token)
    if not payload or not payload.get("sub"):
        await ws.close(code=1008); return
    db=SessionLocal()
    try:
        u=db.get(User,int(payload["sub"]))
        if not u or not u.is_active: await ws.close(code=1008); return
    except Exception:
        await ws.close(code=1008); return
    finally: db.close()
    await ws.accept(); hub.clients.add(ws)
    try:
        while True: await ws.receive_text()
    except WebSocketDisconnect: hub.clients.discard(ws)
