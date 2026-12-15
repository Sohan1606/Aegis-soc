from datetime import datetime, timezone
class CaseManager:
 STATES={'Open','Investigating','Containment','Eradication','Recovery','Closed'}
 def transition(self,case,status,actor='analyst'):
  if status not in self.STATES: raise ValueError('Invalid case state')
  old=case.status; case.status=status
  import json
  audit=json.loads(case.audit or '[]'); audit.append({'at':datetime.now(timezone.utc).isoformat(),'actor':actor[:80],'from':old,'to':status}); case.audit=json.dumps(audit)
  return case
