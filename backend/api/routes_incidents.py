"""Incident API contract helpers. Lifecycle handlers are registered in backend.app."""
from pydantic import BaseModel, Field
class IncidentStatusUpdate(BaseModel): status:str=Field(min_length=2,max_length=32)
INCIDENT_STATES={'Open','Investigating','Containment','Eradication','Recovery','Closed'}
