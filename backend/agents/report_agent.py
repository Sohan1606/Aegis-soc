from datetime import datetime, timezone
class ReportAgent:
 def generate(self, alert, analysis): return {'generated_at':datetime.now(timezone.utc).isoformat(),'summary':f"{analysis['classification']['label']} alert, risk {analysis['risk']['score']}/100 ({analysis['risk']['tier']}). Human validation recommended.",'alert':alert,'analysis':analysis,'recommendations':['Validate source and destination context','Review related events before containment','Document analyst decision']}
