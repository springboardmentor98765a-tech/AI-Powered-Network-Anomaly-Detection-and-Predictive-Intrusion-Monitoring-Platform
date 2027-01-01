from datetime import datetime
from typing import Literal

from pydantic import (
    BaseModel,
    EmailStr,
    Field,
    ConfigDict,
    field_validator,
    TypeAdapter
)

from .models import (
    Role,
    ApprovalStatus,
    AlertSource,
    AlertSeverity,
    AlertStatus,
    IncidentStatus
)


# ==========================================
# DEVELOPER EMAIL VALIDATION
# ==========================================

DEVELOPER_EMAILS = {
    "analyst@netshield.test",
    "soc@netshield.test",
    "enterprise@netshield.test",
    "admin@netshield.test"
}


# ==========================================
# REGISTRATION REQUEST
# ==========================================

class RegisterRequest(BaseModel):

    full_name: str = Field(
        min_length=2,
        max_length=120
    )

    email: EmailStr

    password: str = Field(
        min_length=8,
        max_length=128
    )

    role: Role = Role.SECURITY_ANALYST

    organization_name: str | None = Field(
        default=None,
        max_length=180
    )


    @field_validator("full_name", "organization_name", mode="before")
    @classmethod
    def normalize_registration_text(cls, value):
        if isinstance(value, str):
            return value.strip()
        return value


# ==========================================
# LOGIN REQUEST
# ==========================================

class LoginRequest(BaseModel):

    email: str = Field(
        min_length=3,
        max_length=255
    )

    password: str = Field(
        min_length=1,
        max_length=128
    )

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str):

        email = value.strip().lower()

        if email in DEVELOPER_EMAILS:
            return email

        return str(
            TypeAdapter(EmailStr).validate_python(email)
        )


# ==========================================
# USER RESPONSE
# ==========================================

class UserResponse(BaseModel):

    id: int

    full_name: str

    email: str

    role: Role

    organization_name: str | None

    is_active: bool

    is_verified: bool

    approval_status: ApprovalStatus

    model_config = ConfigDict(
        from_attributes=True
    )


# ==========================================
# ACCOUNT APPROVAL RESPONSE
# ==========================================

class AccountApprovalResponse(UserResponse):

    created_at: datetime

    reviewed_by: int | None

    reviewed_at: datetime | None

    rejection_reason: str | None


# ==========================================
# ACCOUNT APPROVAL REQUEST
# ==========================================

class AccountApprovalRequest(BaseModel):

    action: Literal["APPROVE", "REJECT"]

    rejection_reason: str | None = Field(
        default=None,
        max_length=500
    )

# ==========================================
# USER MANAGEMENT RESPONSE
# ==========================================

class ManagedUserResponse(UserResponse):

    created_at: datetime

    reviewed_by: int | None

    reviewed_at: datetime | None


# ==========================================
# USER ROLE UPDATE REQUEST
# ==========================================

class UserRoleUpdateRequest(BaseModel):

    role: Role


# ==========================================
# USER STATUS UPDATE REQUEST
# ==========================================

class UserStatusUpdateRequest(BaseModel):

    is_active: bool


# ==========================================
# ALERT IMPORT REQUEST
# ==========================================

class AlertImportRequest(BaseModel):

    flow_id: int = Field(gt=0)


# ==========================================
# ALERT STATUS UPDATE REQUEST
# ==========================================

class AlertStatusUpdateRequest(BaseModel):

    status: AlertStatus

    notes: str | None = Field(
        default=None,
        max_length=2000
    )


# ==========================================
# ALERT ASSIGNMENT REQUEST
# ==========================================

class AlertAssignmentRequest(BaseModel):

    assigned_to: int = Field(gt=0)


# ==========================================
# ALERT SEVERITY UPDATE REQUEST
# ==========================================

class AlertSeverityUpdateRequest(BaseModel):

    severity: AlertSeverity

    reason: str = Field(
        min_length=1,
        max_length=1000
    )


# ==========================================
# ALERT INVESTIGATION NOTES
# ==========================================

class AlertNoteRequest(BaseModel):

    notes: str = Field(
        min_length=1,
        max_length=2000
    )


# ==========================================
# SECURITY ALERT RESPONSE
# ==========================================

class SecurityAlertResponse(BaseModel):

    id: int

    source: AlertSource

    source_reference: str

    attack_type: str

    severity: AlertSeverity

    status: AlertStatus

    protocol: str | None

    source_ip: str | None

    destination_ip: str | None

    source_port: int | None

    destination_port: int | None

    flow_duration: float | None

    confidence_score: float | None

    description: str | None

    assigned_to: int | None

    acknowledged_by: int | None

    acknowledged_at: datetime | None

    resolved_by: int | None

    resolved_at: datetime | None

    resolution_notes: str | None

    detected_at: datetime | None

    # ==========================================
    # MODULE 5 - RISK AND SECURITY PRIORITY
    # ==========================================

    risk_score: int | None = None

    risk_level: str | None = None

    priority: str | None = None

    risk_policy_version: str | None = None

    risk_factors: dict | None = None

    is_anomaly: bool | None = None

    occurrence_count: int = 1

    asset_criticality: str = "UNKNOWN"

    response_due_at: datetime | None = None

    last_seen_at: datetime | None = None

    correlation_key: str | None = None

    created_at: datetime

    updated_at: datetime

    model_config = ConfigDict(
        from_attributes=True
    )


# ==========================================
# ALERT HISTORY RESPONSE
# ==========================================

class AlertHistoryResponse(BaseModel):

    id: int

    alert_id: int

    action: str

    previous_status: str | None

    new_status: str | None

    previous_value: str | None

    new_value: str | None

    notes: str | None

    performed_by: int | None

    created_at: datetime

    model_config = ConfigDict(
        from_attributes=True
    )

# ==========================================
# INCIDENT CREATION REQUEST
# ==========================================

class IncidentCreateRequest(BaseModel):

    title: str = Field(
        min_length=3,
        max_length=200
    )

    description: str = Field(
        min_length=5,
        max_length=5000
    )

    severity: AlertSeverity = AlertSeverity.MEDIUM

    alert_ids: list[int] = Field(
        default_factory=list,
        max_length=100
    )

    assigned_to: int | None = Field(
        default=None,
        gt=0
    )


# ==========================================
# INCIDENT STATUS UPDATE
# ==========================================

class IncidentStatusUpdateRequest(BaseModel):

    status: IncidentStatus

    notes: str | None = Field(
        default=None,
        max_length=2000
    )


# ==========================================
# INCIDENT ASSIGNMENT REQUEST
# ==========================================

class IncidentAssignmentRequest(BaseModel):

    assigned_to: int = Field(gt=0)


# ==========================================
# INCIDENT ALERT LINK REQUEST
# ==========================================

class IncidentAlertLinkRequest(BaseModel):

    alert_id: int = Field(gt=0)


# ==========================================
# INCIDENT NOTE REQUEST
# ==========================================

class IncidentNoteRequest(BaseModel):

    notes: str = Field(
        min_length=1,
        max_length=2000
    )


# ==========================================
# INCIDENT RESPONSE
# ==========================================

class SecurityIncidentResponse(BaseModel):

    id: int

    title: str

    description: str

    severity: AlertSeverity

    status: IncidentStatus

    created_by: int

    assigned_to: int | None

    contained_at: datetime | None

    resolved_by: int | None

    resolved_at: datetime | None

    resolution_notes: str | None

    closed_by: int | None

    closed_at: datetime | None

        # ==========================================
    # MODULE 5 - INCIDENT RISK AND PRIORITY
    # ==========================================

    risk_score: int | None = None

    risk_level: str | None = None

    priority: str | None = None

    response_due_at: datetime | None = None

    escalated_at: datetime | None = None

    escalation_reason: str | None = None

    disposition: str | None = None

    created_at: datetime

    updated_at: datetime

    model_config = ConfigDict(
        from_attributes=True
    )


# ==========================================
# INCIDENT LINKED ALERT RESPONSE
# ==========================================

class IncidentAlertResponse(BaseModel):

    id: int

    incident_id: int

    alert_id: int

    linked_by: int

    linked_at: datetime

    model_config = ConfigDict(
        from_attributes=True
    )


# ==========================================
# INCIDENT HISTORY RESPONSE
# ==========================================

class IncidentHistoryResponse(BaseModel):

    id: int

    incident_id: int

    action: str

    previous_status: str | None

    new_status: str | None

    previous_value: str | None

    new_value: str | None

    notes: str | None

    performed_by: int

    created_at: datetime

    model_config = ConfigDict(
        from_attributes=True
    )

# ==========================================
# ML PREDICTION REQUEST
# ==========================================

class MLPredictionRequest(BaseModel):

    features: dict[str, float]

    model_config = ConfigDict(
        extra="forbid",
        allow_inf_nan=False
    )


# ==========================================
# RANDOM FOREST PREDICTION RESPONSE
# ==========================================

class RandomForestPredictionResponse(BaseModel):

    predicted_class: str

    confidence: float

    confidence_level: str

    class_probabilities: dict[str, float]


# ==========================================
# ISOLATION FOREST PREDICTION RESPONSE
# ==========================================

class IsolationForestPredictionResponse(BaseModel):

    anomaly_score: float

    threshold: float

    is_anomaly: bool


# ==========================================
# ML RISK ASSESSMENT RESPONSE
# ==========================================

class MLRiskAssessmentResponse(BaseModel):

    classification: str

    risk_level: str

    requires_review: bool

    description: str


# ==========================================
# HYBRID ML PREDICTION RESPONSE
# ==========================================

class MLPredictionResponse(BaseModel):

    engine: str

    engine_version: str

    mode: str

    random_forest: RandomForestPredictionResponse

    isolation_forest: IsolationForestPredictionResponse

    assessment: MLRiskAssessmentResponse

# ==========================================
# TEAM MANAGEMENT SCHEMAS
# ==========================================

from pydantic import BaseModel, Field, ConfigDict
from datetime import datetime


class TeamCreateRequest(BaseModel):

    name: str = Field(
        min_length=2,
        max_length=150
    )

    description: str | None = Field(
        default=None,
        max_length=2000
    )

    organization_name: str = Field(
        min_length=2,
        max_length=180
    )


class TeamUpdateRequest(BaseModel):

    name: str = Field(
        min_length=2,
        max_length=150
    )

    description: str | None = Field(
        default=None,
        max_length=2000
    )


class TeamMemberRequest(BaseModel):

    user_id: int = Field(gt=0)


class TeamLeaderRequest(BaseModel):

    user_id: int | None = Field(
        default=None,
        gt=0
    )


class TeamStatusRequest(BaseModel):

    is_active: bool


class TeamMemberResponse(BaseModel):

    user_id: int

    full_name: str

    email: str

    role: str

    is_active: bool

    joined_at: datetime


class SecurityTeamResponse(BaseModel):

    model_config = ConfigDict(from_attributes=True)

    id: int

    name: str

    description: str | None

    organization_name: str

    leader_id: int | None

    is_active: bool

    created_by: int

    created_at: datetime

    updated_at: datetime