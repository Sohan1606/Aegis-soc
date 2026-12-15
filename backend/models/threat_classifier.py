"""Trainable optional sklearn classifier with deterministic rule-based fallback."""
import re
LABELS=['Malware','Phishing','Brute Force','DDoS','Data Exfiltration','Insider Threat','Lateral Movement','C2 Communication','Reconnaissance','Clean']
KEYS={'Brute Force':('brute','failed login','ssh','authentication failure','password spray'),'Phishing':('phish','email','malicious url'),'Malware':('malware','ransomware','trojan','hash detected','quarantine'),'Reconnaissance':('scan','port probe','recon'),'Data Exfiltration':('exfil','large outbound','upload'),'Lateral Movement':('lateral','rdp','psexec'),'C2 Communication':('beacon','command and control','c2'),'DDoS':('ddos','flood','syn flood'),'Insider Threat':('insider','unusual download')}
class ThreatClassifier:
 def __init__(self): self.model=None
 def predict(self,text,source='unknown'):
  low=f'{text} {source}'.lower(); counts={label:sum(k in low for k in terms) for label,terms in KEYS.items()}; label=max(counts,key=counts.get) if max(counts.values(),default=0)>0 else 'Clean'; confidence=.84 if label!='Clean' else .72
  if self.model:
   try: label=str(self.model.predict([low])[0]); confidence=.9
   except Exception: pass
  return {'label':label,'confidence':confidence}
 def train(self, texts=None, labels=None, path=None):
  try:
   from sklearn.ensemble import RandomForestClassifier
   from sklearn.feature_extraction.text import TfidfVectorizer
   from sklearn.pipeline import make_pipeline
   from sklearn.naive_bayes import MultinomialNB
   texts=texts or ['failed ssh login brute force','malware ransomware hash','phishing email malicious url','port scanning reconnaissance','clean scheduled backup']*10
   labels=labels or ['Brute Force','Malware','Phishing','Reconnaissance','Clean']*10
   self.model=make_pipeline(TfidfVectorizer(),MultinomialNB()).fit(texts,labels)
   if path:
    import joblib; joblib.dump(self.model,path)
   return True
  except ImportError: return False
