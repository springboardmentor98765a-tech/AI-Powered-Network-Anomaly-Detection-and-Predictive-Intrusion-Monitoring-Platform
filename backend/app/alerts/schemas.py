
from typing import Optional

from pydantic import BaseModel, Field


# ==========================================
# UPDATE INCIDENT
# ==========================================

class IncidentUpdate(BaseModel):
    assigned_to: Optional[int] = None
    status: Optional[str] = None
    investigation_notes: Optional[str] = None
    resolution_notes: Optional[str] = None


# ==========================================
# CREATE INCIDENT COMMENT
# ==========================================

class IncidentCommentCreate(BaseModel):
    comment: str = Field(
        ...,
        min_length=1,
        max_length=5000,
        description="Investigation comment"
    )
