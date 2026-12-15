"""Defensive multi-format normalizer for JSON, RFC5424-ish syslog, CEF, CSV and raw text."""
import csv, io, json, re, hashlib
from datetime import datetime, timezone
from typing import Any

def _first(d, *keys, default=''):
    for k in keys:
        if k in d and d[k] not in (None, ''): return d[k]
    return default

def normalize_log(item: Any, source='unknown') -> dict:
    if isinstance(item, str):
        raw=item.strip(); d={}
        if raw.startswith('{'):
            try: d=json.loads(raw)
            except (ValueError, TypeError): pass
        if not d and raw.upper().startswith('CEF:'):
            parts=raw.split('|', 7); d={'event_type':parts[4] if len(parts)>4 else 'CEF event','severity':parts[3] if len(parts)>3 else 'INFO','raw_message':raw}
            if len(parts)>7:
                for pair in re.split(r'\s+(?=[A-Za-z]+=)',parts[7]):
                    if '=' in pair:
                        k,v=pair.split('=',1); d[k]=v
        if not d:
            m=re.match(r'<\d+>(\d{4}-\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)',raw)
            if m: d={'timestamp':m.group(1),'host':m.group(2),'event_type':m.group(5),'raw_message':raw}
            else: d={'raw_message':raw,'event_type':'Raw event'}
    elif isinstance(item, dict): d=dict(item); raw=str(_first(d,'raw_message','message','msg',default=json.dumps(d,ensure_ascii=False)))
    else: raise ValueError('Each log must be an object or a string')
    raw=str(_first(d,'raw_message','message','msg',default=raw if 'raw' in locals() else json.dumps(d,ensure_ascii=False)))[:12000]
    ts=_first(d,'timestamp','@timestamp','time','datetime')
    try:
        parsed=datetime.fromisoformat(str(ts).replace('Z','+00:00')) if ts else datetime.now(timezone.utc)
        if parsed.tzinfo is None: parsed=parsed.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError): parsed=datetime.now(timezone.utc)
    def ipval(v):
        v=str(v or '')
        return v if len(v)<64 and re.fullmatch(r'[0-9a-fA-F:.]+',v) else ''
    sev=str(_first(d,'severity','level','priority',default='INFO')).upper()
    sev={'0':'CRITICAL','1':'HIGH','2':'MEDIUM','3':'LOW','4':'INFO','5':'INFO','6':'INFO','7':'INFO','WARNING':'MEDIUM','WARN':'MEDIUM','ERROR':'HIGH'}.get(sev,sev)
    if sev not in {'CRITICAL','HIGH','MEDIUM','LOW','INFO'}: sev='INFO'
    result={'timestamp':parsed.isoformat(),'source_ip':ipval(_first(d,'source_ip','src_ip','src','client_ip','sourceAddress')),
      'dest_ip':ipval(_first(d,'dest_ip','dst_ip','dst','destination_ip','destinationAddress')),
      'event_type':str(_first(d,'event_type','event','action','signature','name',default=source.title()))[:100],
      'severity':sev,'raw_message':raw,'metadata':{k:v for k,v in d.items() if k not in {'raw_message','message','msg'}},'source':str(source)[:60]}
    result['fingerprint']=hashlib.sha256((result['timestamp'][:16]+result['source_ip']+result['dest_ip']+result['event_type']+raw).encode()).hexdigest()
    return result

def parse_csv(text: str):
    return list(csv.DictReader(io.StringIO(text)))
def normalize_batch(items, source='unknown'):
    if not isinstance(items,list): items=[items]
    if len(items)>500: raise ValueError('Batch exceeds maximum of 500 logs')
    out=[]
    for item in items:
        try: out.append(normalize_log(item,source))
        except (ValueError,TypeError): continue
    return out
