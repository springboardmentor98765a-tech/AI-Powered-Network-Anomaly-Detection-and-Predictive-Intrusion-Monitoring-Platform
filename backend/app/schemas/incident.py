
from typing import Optional

from pydantic import BaseModel, Field


class IncidentUpdate(BaseModel):
    assigned_to: Optional[int] = None

    status: Optional[str] = None

    investigation_notes: Optional[str] = None

    resolution_notes: Optional[str] = None
