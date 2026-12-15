from datetime import datetime, timezone

def correlate(events, window_minutes=30):
 groups=[]
 for e in sorted(events,key=lambda x:x.get('timestamp','')):
  ts=e.get('timestamp','')
  candidates=[]
  for g in groups:
   prev=g['events'][-1]; same=bool(e.get('source_ip')) and e.get('source_ip')==prev.get('source_ip')
   try: close=abs((datetime.fromisoformat(ts.replace('Z','+00:00'))-datetime.fromisoformat(prev['timestamp'].replace('Z','+00:00'))).total_seconds())<=window_minutes*60
   except Exception: close=False
   if same and close: candidates.append(g)
  if candidates: candidates[0]['events'].append(e)
  else: groups.append({'events':[e]})
 return [g for g in groups if len(g['events'])>1]
