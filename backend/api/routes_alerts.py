"""Alert API contracts and validation helpers. HTTP handlers are registered in backend.app."""
from pydantic import BaseModel, Field
class AlertQuery(BaseModel):
 page:int=Field(default=1,ge=1); limit:int=Field(default=50,ge=1,le=200); severity:str|None=None; status:str|None=None; q:str|None=Field(default=None,max_length=120)
ALERT_STATUSES={'Open','Acknowledged','Escalated','Closed'}
