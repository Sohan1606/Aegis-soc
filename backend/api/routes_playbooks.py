"""Playbook API contracts. Handler in backend.app returns approval-required steps only."""
from pydantic import BaseModel, Field
class PlaybookExecutionRequest(BaseModel): incident_id:int|None=None; approved:bool=False
