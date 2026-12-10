from datetime import datetime
from pydantic import BaseModel, EmailStr, Field


class ThreatAlertCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=160)
    attack_category: str = Field(..., min_length=2, max_length=50)
    source_ip: str = Field(..., min_length=3, max_length=45)
    destination_ip: str = Field("10.0.0.5", max_length=45)
    target_port: int | None = Field(None, ge=0, le=65535)
    intended_target: str = Field(..., min_length=2, max_length=150)
    reason_generated: str = Field(..., min_length=5, max_length=1000)
    risk_score_100: float = Field(..., ge=0.0, le=100.0)
    action_taken: str = Field("Logged", max_length=40)


class ThreatAlertResponse(BaseModel):
    id: int
    alert_code: str
    predicted_threat_id: int | None = None
    title: str
    attack_category: str
    source_ip: str
    destination_ip: str
    target_port: int | None = None
    intended_target: str
    reason_generated: str
    risk_score_100: float
    risk_score_10: float
    priority_tier: str
    priority_label: str
    risk_source_note: str
    status: str
    action_taken: str
    notification_dispatched: bool
    incident_id: int | None = None
    incident_code: str | None = None
    incident_status: str | None = None
    created_at: datetime


class IncidentNoteResponse(BaseModel):
    id: int
    incident_id: int
    author_username: str
    author_name: str
    note_text: str
    created_at: datetime

    class Config:
        from_attributes = True


class IncidentNoteCreateRequest(BaseModel):
    note_text: str = Field(..., min_length=3, max_length=1500)


class IncidentStatusUpdateRequest(BaseModel):
    status: str = Field(..., pattern="^(OPEN|IN_PROGRESS|COMPLETED)$")


class SecurityIncidentResponse(BaseModel):
    id: int
    incident_code: str
    alert_id: int
    alert_code: str | None = None
    title: str
    reason_generated: str
    source_ip: str
    destination_ip: str
    target_port: int | None = None
    intended_target: str
    risk_score_100: float
    priority_tier: str
    status: str
    assigned_to_id: int | None = None
    assigned_to_name: str | None = None
    notes: list[IncidentNoteResponse] = []
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None = None


class NotificationPreferenceResponse(BaseModel):
    user_id: int
    username: str
    masked_email: str | None = None
    masked_mobile: str | None = None
    has_email: bool
    has_mobile: bool
    preferred_channel: str
    push_enabled: bool
    min_priority_for_push: str
    updated_at: datetime


class NotificationPreferenceUpdateRequest(BaseModel):
    email: EmailStr | None = None
    mobile_number: str | None = Field(None, min_length=7, max_length=25)
    preferred_channel: str = Field(..., pattern="^(EMAIL|MOBILE|BOTH|NONE)$")
    push_enabled: bool = True
    min_priority_for_push: str = Field("MEDIUM", pattern="^(CRITICAL|HIGH|MEDIUM|LOW)$")


class NotificationDispatchResponse(BaseModel):
    id: int
    alert_id: int
    alert_code: str | None = None
    recipient_username: str
    channel: str
    recipient_masked: str
    priority_tier: str
    risk_score_100: float
    message_summary: str
    delivery_status: str
    sent_at: datetime


class AlertsOverviewResponse(BaseModel):
    total_alerts: int
    critical_priority_count: int
    high_priority_count: int
    medium_priority_count: int
    low_priority_count: int
    open_incidents_count: int
    in_progress_incidents_count: int
    completed_incidents_count: int
    notifications_sent_count: int
