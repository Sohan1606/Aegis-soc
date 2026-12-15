import json, random
from datetime import datetime, timedelta, timezone
from backend.database.db import Base, engine, SessionLocal
from backend.database.models_db import Alert, Incident, Playbook
from backend.core.mitre_mapper import map_threat
EVENTS=[('Brute Force','HIGH','T1110','ssh failed password from hostile IP'),('Phishing','HIGH','T1566','phishing email contains hxxps://secure-check.example/login'),('Malware','CRITICAL','T1059','endpoint malware hash detected and quarantined'),('Reconnaissance','MEDIUM','T1046','port scan across exposed services'),('Data Exfiltration','CRITICAL','T1041','unusual large outbound transfer to 203.0.113.45'),('Lateral Movement','HIGH','T1021','unexpected RDP authentication from workstation'),('C2 Communication','HIGH','T1071','periodic beacon to suspicious domain'),('DDoS','HIGH','T1498','SYN flood traffic rate threshold exceeded'),('Clean','LOW','','scheduled backup completed successfully'),('Clean','INFO','','routine user authentication successful')]
def seed():
 Base.metadata.create_all(bind=engine); db=SessionLocal()
 try:
  if db.query(Alert).count(): return
  random.seed(113); now=datetime.now(timezone.utc); alerts=[]
  for i in range(240):
   kind,sev,mitre,msg=EVENTS[i%len(EVENTS)]; is_tp=(i%10)<7
   if not is_tp: kind,sev,mitre,msg='Clean','INFO','','routine maintenance event, benign activity'
   source=f"198.51.100.{(i//3)%200+1}" if kind!='Clean' else f"10.0.{i%24}.{i%250+1}"
   timestamp=now-timedelta(hours=random.uniform(0,168)); dest=f"10.0.{(i%24)+1}.{(i%200)+1}"
   a=Alert(timestamp=timestamp,source_ip=source,dest_ip=dest,event_type=kind,severity=sev,status='Open' if sev in ('CRITICAL','HIGH') and is_tp else random.choice(['Open','Acknowledged','Closed']),risk_score=random.randint(68,98) if sev=='CRITICAL' else random.randint(42,86) if is_tp else random.randint(2,22),mitre=mitre,raw_message=msg,is_true_positive=is_tp,metadata_json=json.dumps({'sensor':'aegis-demo','protocol':random.choice(['TCP','UDP','HTTPS'])}))
   alerts.append(a)
  db.add_all(alerts); db.flush()
  for title,sev,desc in [('Credential attack against VPN','HIGH','Repeated authentication failures correlated by source IP.'),('Malware containment review','CRITICAL','Endpoint protection reported a suspicious payload.'),('Outbound transfer anomaly','CRITICAL','Large outbound transfer requires analyst validation.')]:
   subset=[a for a in alerts if title.split()[0].lower() in (a.event_type or '').lower()][:8]
   db.add(Incident(title=title,severity=sev,description=desc,alert_ids=json.dumps([a.id for a in subset]),timeline=json.dumps([{'at':a.timestamp.isoformat(),'event':a.event_type} for a in subset]),mitre=json.dumps(list({a.mitre for a in subset if a.mitre}))))
  for name,trig,steps in [('Brute Force Response','Brute Force',['Validate source','Check account lockouts','Request firewall block approval']),('Malware Response','Malware',['Review endpoint telemetry','Request isolate approval','Verify recovery']),('Phishing Response','Phishing',['Inspect message headers','Analyze URL/hash','Notify affected users']),('Ransomware Response','Ransomware',['Escalate to incident commander','Preserve evidence','Request containment approval']),('Exfiltration Response','Data Exfiltration',['Validate transfer context','Review DLP evidence','Escalate to data owner'])]:
   db.add(Playbook(name=name,trigger=trig,steps=json.dumps(steps)))
  db.commit()
 finally: db.close()
if __name__=='__main__': seed()
