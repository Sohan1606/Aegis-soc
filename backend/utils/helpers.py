import json
from datetime import datetime, timezone
def utc_iso(): return datetime.now(timezone.utc).isoformat()
def safe_json(value,default=None):
 try:return json.loads(value) if value else (default if default is not None else {})
 except (ValueError,TypeError):return default if default is not None else {}
def bounded_int(value,default,minimum,maximum):
 try:return max(minimum,min(maximum,int(value)))
 except (TypeError,ValueError):return default
