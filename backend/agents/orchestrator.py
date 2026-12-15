from backend.models.threat_classifier import ThreatClassifier
from backend.models.risk_scorer import score_risk
from backend.core.ioc_extractor import extract_iocs
from backend.core.mitre_mapper import map_threat

class Orchestrator:
 def __init__(self): self.classifier=ThreatClassifier(); self.activity=[]
 def analyze(self, alert):
  text=alert.get('raw_message','')+' '+alert.get('event_type','')
  pred=self.classifier.predict(text); iocs=extract_iocs(text); mitre=map_threat(pred['label'])
  anomaly=min(1,.15+len(iocs.get('ip',[]))*.1+len(iocs.get('hash',[]))*.25)
  risk=score_risk(pred['confidence'],anomaly,.75 if iocs else .1,.7,.8 if mitre['id'] else .2,.6)
  triage='True Positive' if pred['label']!='Clean' and risk['score']>=40 else 'Needs Investigation' if risk['score']>=25 else 'False Positive'
  decision={'triage':triage,'classification':pred,'risk':risk,'iocs':iocs,'mitre':mitre,'investigation':f"Observed {pred['label']} indicators; {sum(len(v) for v in iocs.values())} IOC(s) extracted. Correlation and reputation are heuristic in local demo mode.",'response':'Approval required for containment actions. No external firewall/EDR action was executed.','steps':['Triage evaluated alert context','IOC extraction completed','Rule-based threat classification completed','Risk factors scored','Human approval gate applied']}
  self.activity.insert(0,decision); self.activity=self.activity[:100]; return decision
