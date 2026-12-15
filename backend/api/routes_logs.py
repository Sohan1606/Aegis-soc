"""Log API request contracts. Ingestion and search handlers are registered in backend.app."""
from pydantic import BaseModel, Field
class LogBatch(BaseModel): logs:list[dict|str]=Field(min_length=1,max_length=500); source:str=Field(default='unknown',max_length=60)
