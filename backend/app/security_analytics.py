"""Module 6: administrator-only local demonstration aggregates."""
from collections import Counter
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from .database import get_db
from .models import SecurityAlert, SecurityIncident, Role
from .response_tasks import ResponseTask


def label(value):
    return str(getattr(value, 'value', value) or 'UNASSESSED')


def distribution(rows, field):
    return [{'name': k, 'count': v} for k, v in Counter(label(getattr(r, field)) for r in rows).most_common()]


def build_summary(alerts, incidents, tasks, now, days):
    start = now.date() - timedelta(days=days-1)
    timeline = {str(start + timedelta(days=i)): 0 for i in range(days)}
    for a in alerts:
        key = str(a.created_at.date())
        if key in timeline:
            timeline[key] += 1
    scores = [a.risk_score for a in alerts if a.risk_score is not None]
    active = [a for a in alerts if label(a.status) != 'RESOLVED']
    closed = [i for i in incidents if label(i.status) in ('RESOLVED','CLOSED')]
    durations = [(i.resolved_at-i.created_at).total_seconds()/60 for i in incidents if i.resolved_at and i.resolved_at >= i.created_at]
    threats = distribution(alerts, 'attack_type')
    def advice(name):
        n = name.lower()
        if 'brute' in n: return 'Review authentication logs, enforce MFA and rate-limit failed logins.'
        if 'dos' in n: return 'Review traffic baselines and upstream rate-limiting controls.'
        if 'scan' in n: return 'Review exposed services and firewall policy.'
        return 'Validate detection evidence and investigate affected assets.'
    risk_timeline = {day: dict(date=day, LOW=0, MEDIUM=0, HIGH=0, CRITICAL=0, UNASSESSED=0) for day in timeline}
    for a in alerts:
        day = str(a.created_at.date())
        level = label(a.risk_level)
        if day in risk_timeline:
            risk_timeline[day][level if level in ('LOW','MEDIUM','HIGH','CRITICAL') else 'UNASSESSED'] += 1
    def observed(field):
        return [dict(name=str(k), count=v) for k,v in Counter(getattr(a,field,None) for a in alerts if getattr(a,field,None) is not None and str(getattr(a,field,None)).strip()).most_common(8)]
    peak = max(timeline, key=timeline.get) if alerts else None
    return dict(risk_timeline=list(risk_timeline.values()), targeted_ports=observed('destination_port'), observed_sources=observed('source_ip'), protocols=observed('protocol'), peak_day=peak, peak_count=timeline[peak] if peak else 0, generated_at=now.isoformat(), days=days, scope='LOCAL_ADMIN_DEMO', metrics=dict(alerts=len(alerts), active_alerts=len(active), critical_alerts=sum(a.priority=='P1' for a in active), average_risk=round(sum(scores)/len(scores),1) if scores else None, incidents=len(incidents), completed_incidents=len(closed), incident_resolution_rate=round(100*len(closed)/len(incidents),1) if incidents else None, tasks=len(tasks), closed_tasks=sum(t.status=='CLOSED' for t in tasks), mean_resolution_minutes=round(sum(durations)/len(durations),1) if durations else None, overdue_alerts=sum(a.response_due_at is not None and a.response_due_at < now and label(a.status)=='NEW' for a in active)), timeline=[dict(date=k,count=v) for k,v in timeline.items()], attacks=threats, risk=distribution(alerts,'risk_level'), priorities=distribution(alerts,'priority'), incident_status=distribution(incidents,'status'), task_status=distribution(tasks,'status'), intelligence=[dict(**x,recommendation=advice(x['name'])) for x in threats[:10]])


def build_analytics_router(current_user):
    router = APIRouter(prefix='/analytics', tags=['Module 6 Analytics'])
    @router.get('/overview')
    def overview(days: int=Query(30,ge=1,le=90), user=Depends(current_user), db=Depends(get_db)):
        if user.role != Role.ADMINISTRATOR:
            raise HTTPException(403, 'Operational analytics restricted to administrators until tenant isolation is implemented.')
        now = datetime.now(timezone.utc)
        start = (now-timedelta(days=days-1)).replace(hour=0,minute=0,second=0,microsecond=0)
        def rows(model):
            return db.scalars(select(model).where(model.created_at>=start,model.created_at<=now)).all()
        return build_summary(rows(SecurityAlert),rows(SecurityIncident),rows(ResponseTask),now,days)
    return router
