from .employee_identity import employee_code
from datetime import datetime, timezone
from typing import Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, select, or_, and_, func
from .database import Base, get_db
from .models import User, Role, ApprovalStatus, SecurityTeam, SecurityTeamMember, SecurityNotification, SecurityIncident
from .notification_service import preferences

RANK = {Role.SECURITY_ANALYST: 1, Role.SOC_TEAM: 2, Role.ENTERPRISE: 3, Role.ADMINISTRATOR: 4}
class ResponseTask(Base):
    __tablename__ = 'response_tasks'
    id = Column(Integer, primary_key=True)
    organization = Column(String(180), nullable=False, index=True)
    creator_id = Column(Integer, ForeignKey('users.id'), nullable=False)
    employee_id = Column(Integer, ForeignKey('users.id'), nullable=True)
    team_id = Column(Integer, ForeignKey('security_teams.id'), nullable=True)
    incident_id = Column(Integer, ForeignKey('security_incidents.id'), nullable=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    priority = Column(String(10), nullable=False)
    status = Column(String(20), nullable=False, default='OPEN')
    remark = Column(Text, nullable=True)
    closed_by = Column(Integer, ForeignKey('users.id'), nullable=True)
    closed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

class TaskCreate(BaseModel):
    title: str = Field(min_length=3,max_length=200)
    description: str = Field(min_length=5,max_length=4000)
    priority: Literal['P1','P2','P3','P4'] = 'P2'
    employee_id: int | None = Field(default=None,gt=0)
    team_id: int | None = Field(default=None,gt=0)
    incident_id: int | None = Field(default=None,gt=0)

    @field_validator("title", "description", mode="before")
    @classmethod
    def strip_text(cls, value):
        return value.strip() if isinstance(value, str) else value

class TaskUpdate(BaseModel):
    status: Literal['IN_PROGRESS','CLOSED']
    remark: str = Field(default='',max_length=4000)

def active_users():
    return select(User).where(User.is_active.is_(True), User.approval_status==ApprovalStatus.APPROVED)

def employee(u):
    return dict(id=u.id, employee_code=employee_code(u), full_name=u.full_name, role=u.role.value, organization=u.organization_name)

def team_members(db, team_id, organization):
    return db.scalars(active_users().join(SecurityTeamMember,SecurityTeamMember.user_id==User.id).join(SecurityTeam,SecurityTeam.id==SecurityTeamMember.team_id).where(SecurityTeam.id==team_id,SecurityTeam.is_active.is_(True),SecurityTeam.organization_name==organization,SecurityTeamMember.is_active.is_(True),User.organization_name==organization)).all()

def participants(db,t):
    if t.team_id: return {u.id for u in team_members(db,t.team_id,t.organization)}
    return {t.employee_id} if t.employee_id else set()

def access(db,t,u):
    if u.role==Role.ADMINISTRATOR: return True
    if not u.organization_name or u.organization_name!=t.organization: return False
    if u.id==t.creator_id or u.id in participants(db,t): return True
    creator=db.get(User,t.creator_id)
    return creator is not None and RANK[u.role]>RANK[creator.role]

def serialize(t):
    return {k:getattr(t,k) for k in ('id','organization','creator_id','employee_id','team_id','incident_id','title','description','priority','status','remark','closed_by','closed_at','created_at')}

def task_notice(db, ids, t, event):
    for u in db.scalars(active_users().where(User.id.in_(ids))).all():
        if access(db,t,u) and preferences(db,u.id)['incident_updates']:
            db.add(SecurityNotification(user_id=u.id,event_type=event,title='Response task update',message=f'Task #{t.id}: {t.status}. Open Response Tasks for details.',priority=t.priority))

def build_task_router(current_user):
    r=APIRouter(prefix='/response',tags=['Response Tasks'])
    @r.get('/identity')
    def identity(u=Depends(current_user)): return employee(u)
    @r.get('/directory')
    def directory(u=Depends(current_user),db=Depends(get_db)):
        if RANK[u.role]<2: return {'employees':[],'teams':[]}
        q=active_users(); tq=select(SecurityTeam).where(SecurityTeam.is_active.is_(True))
        if u.role!=Role.ADMINISTRATOR:
            if not u.organization_name: return {'employees':[],'teams':[]}
            q=q.where(User.organization_name==u.organization_name); tq=tq.where(SecurityTeam.organization_name==u.organization_name)
        return {'employees':[employee(x) for x in db.scalars(q.order_by(User.full_name)).all() if x.organization_name and RANK[x.role]<RANK[u.role]],'teams':[dict(id=t.id,name=t.name,organization=t.organization_name) for t in db.scalars(tq).all() if (members:=team_members(db,t.id,t.organization_name)) and all(RANK[m.role]<RANK[u.role] for m in members)]}
    @r.get('/tasks')
    def listing(u=Depends(current_user),db=Depends(get_db)):
        q=select(ResponseTask).order_by(ResponseTask.id.desc())
        if u.role!=Role.ADMINISTRATOR: q=q.where(ResponseTask.organization==u.organization_name)
        return [serialize(t) for t in db.scalars(q).all() if access(db,t,u)]
    @r.post('/tasks',status_code=201)
    def create(data:TaskCreate,u=Depends(current_user),db=Depends(get_db)):
        if RANK[u.role]<2: raise HTTPException(403,'Assignment not permitted.')
        if bool(data.employee_id)==bool(data.team_id): raise HTTPException(422,'Choose exactly one employee or group.')
        if not data.title.strip() or not data.description.strip(): raise HTTPException(422,'Title and description required.')
        if data.employee_id:
            target=db.scalar(active_users().where(User.id==data.employee_id)); org=target.organization_name if target else None; members=[target] if target else []
        else:
            team=db.get(SecurityTeam,data.team_id); org=team.organization_name if team and team.is_active else None; members=team_members(db,data.team_id,org) if org else []
        if not org or (u.role!=Role.ADMINISTRATOR and org!=u.organization_name) or not members or any(RANK[m.role]>=RANK[u.role] for m in members): raise HTTPException(404,'Eligible assignment target not found.')
        if data.incident_id:
            incident=db.get(SecurityIncident,data.incident_id)
            # Legacy incidents lack tenant ownership. Only admin may attach, and only to their own organization.
            if u.role!=Role.ADMINISTRATOR or org!=u.organization_name or not incident or incident.created_by!=u.id: raise HTTPException(404,'Eligible incident not found.')
        t=ResponseTask(**data.model_dump(),organization=org,creator_id=u.id,status='OPEN'); db.add(t); db.flush()
        task_notice(db,{m.id for m in members},t,'TASK_ASSIGNED'); db.commit(); db.refresh(t); return serialize(t)
    @r.patch('/tasks/{task_id}')
    def change(task_id:int,data:TaskUpdate,u=Depends(current_user),db=Depends(get_db)):
        t=db.scalar(select(ResponseTask).where(ResponseTask.id==task_id).with_for_update())
        if not t or not access(db,t,u): raise HTTPException(404,'Task not found.')
        if u.id not in participants(db,t) and u.id!=t.creator_id and u.role!=Role.ADMINISTRATOR: raise HTTPException(403,'Task update not permitted.')
        if t.status=='CLOSED' or (t.status=='IN_PROGRESS' and data.status!='CLOSED'): raise HTTPException(409,'Invalid task transition.')
        if data.status=='CLOSED':
            if len(data.remark.strip())<5: raise HTTPException(422,'Provide a resolution remark.')
            t.remark=data.remark.strip(); t.closed_by=u.id; t.closed_at=datetime.now(timezone.utc)
        t.status=data.status; task_notice(db,{t.creator_id}|participants(db,t),t,'TASK_UPDATED'); db.commit(); db.refresh(t); return serialize(t)
    return r
