from backend.models.threat_classifier import ThreatClassifier

def test_rule_classifier():
 c=ThreatClassifier(); assert c.predict('many failed ssh login attempts')['label']=='Brute Force'; assert c.predict('routine backup task')['label']=='Clean'
