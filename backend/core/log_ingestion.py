from backend.core.log_parser import normalize_batch
class LogIngestionEngine:
 def __init__(self,max_batch=500): self.max_batch=max_batch; self.seen=set()
 def ingest(self,items,source='unknown'):
  if len(items)>self.max_batch: raise ValueError('batch limit exceeded')
  accepted=[]; duplicates=0
  for row in normalize_batch(items,source):
   if row['fingerprint'] in self.seen: duplicates+=1; continue
   self.seen.add(row['fingerprint']); accepted.append(row)
  return {'accepted':accepted,'duplicates':duplicates}
