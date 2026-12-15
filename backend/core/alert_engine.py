from backend.models.threat_classifier import ThreatClassifier
from backend.models.risk_scorer import score_risk
from backend.core.mitre_mapper import map_threat
class AlertEngine:
 def __init__(self): self.classifier=ThreatClassifier()
 def evaluate(self,log):
  p=self.classifier.predict(log.get('raw_message',''),log.get('source','unknown')); m=map_threat(p['label']); r=score_risk(p['confidence'],.2,.1,.5,.7 if m['id'] else .1,.2)
  return {'classification':p,'mitre':m,'risk':r,'should_alert':p['label']!='Clean' and r['score']>=25}
