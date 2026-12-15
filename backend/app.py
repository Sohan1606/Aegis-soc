"""Aegis SOC demo API. Containment endpoints only record proposed actions; they never execute them."""
import asyncio, csv, hashlib, hmac, ipaddress, json, logging, os, re, time
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any
from fastapi import FastAPI, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import desc
from sqlalchemy.exc import IntegrityError
from backend.config import API_KEY, CORS_ORIGINS, MAX_INGEST_BATCH, SEED_ON_START
from backend.database.db import Base, engine, get_db
from backend.database.models_db import Alert, Incident, SecurityLog, Case, Playbook, AuditEvent, ResponseProposal
from backend.database.seed_data import seed
from backend.core.log_parser import normalize_log, parse_csv
from backend.core.ioc_extractor import extract_iocs
from backend.core.mitre_mapper import TECHNIQUES, map_threat
from backend.agents.orchestrator import Orchestrator

logging.basicConfig(level=os.getenv('LOG_LEVEL','INFO'),format='%(asctime)s %(levelname)s %(name)s %(message)s')
log=logging.getLogger('aegis')
app=FastAPI(title='Aegis SOC Automation',version='1.0.0',description='Local-first SOC demo. Automated response is proposal-only; validate before production use.')
app.add_middleware(CORSMiddleware,allow_origins=CORS_ORIGINS,allow_credentials=False,allow_methods=['GET','POST','PATCH'],allow_headers=['Content-Type','X-API-Key'])
orchestrator=Orchestrator(); clients=set(); history=defaultdict(deque)

@app.middleware('http')
async def boundary_controls(request: Request, call_next):
 ip=request.client.host if request.client else 'unknown'; now=time.monotonic(); q=history[ip]
 while q and now-q[0]>60: q.popleft()
 if len(q)>=180: return __import__('fastapi').responses.JSONResponse({'detail':'Rate limit exceeded; retry after a short pause'},status_code=429)
 q.append(now)
 if len(history)>4096:
  for old_ip in list(history)[:512]: history.pop(old_ip,None)
 protected_api=request.url.path.startswith('/api/') and request.url.path not in {'/api/health','/api/auth/status'} and request.method!='OPTIONS'
 if protected_api:
  if API_KEY and not hmac.compare_digest(request.headers.get('x-api-key',''),API_KEY):
   return __import__('fastapi').responses.JSONResponse({'detail':'Valid X-API-Key required'},status_code=401)
  if not API_KEY and ip not in {'127.0.0.1','::1','localhost','testclient'}:
   return __import__('fastapi').responses.JSONResponse({'detail':'API access is loopback-only until AEGIS_API_KEY is configured'},status_code=403)
 response=await call_next(request)
 response.headers['X-Content-Type-Options']='nosniff'
 response.headers['Referrer-Policy']='no-referrer'
 response.headers['Permissions-Policy']='camera=(), microphone=(), geolocation=()'
 return response

@app.on_event('startup')
def startup():
 Base.metadata.create_all(bind=engine)
 if SEED_ON_START: seed()
 model_path=Path(__file__).resolve().parents[1]/'data'/'trained_models'/'threat_classifier.joblib'
 if model_path.is_file():
  try:
   import joblib
   orchestrator.classifier.model=joblib.load(model_path)
  except Exception: log.exception('trained model could not load; rule-based fallback remains active')

async def broadcast(event, data):
 stale=[]
 for ws in tuple(clients):
  try: await ws.send_json({'event':event,'data':data})
  except Exception: stale.append(ws)
 for ws in stale: clients.discard(ws)

def alert_json(a):
 return {'id':a.id,'timestamp':a.timestamp.isoformat() if a.timestamp else None,'source_ip':a.source_ip,'dest_ip':a.dest_ip,'event_type':a.event_type,'severity':a.severity,'status':a.status,'risk_score':a.risk_score,'mitre':a.mitre,'raw_message':a.raw_message,'metadata':json.loads(a.metadata_json or '{}'),'classification':a.classification,'incident_id':a.incident_id,'is_true_positive':a.is_true_positive}
def incident_json(i): return {'id':i.id,'title':i.title,'severity':i.severity,'status':i.status,'description':i.description,'created_at':i.created_at.isoformat(),'updated_at':i.updated_at.isoformat(),'alert_ids':json.loads(i.alert_ids or '[]'),'timeline':json.loads(i.timeline or '[]'),'mitre':json.loads(i.mitre or '[]')}
def audit_write(db,request,action,entity_type,entity_id,details=None):
 actor=request.client.host if request.client else 'unknown'
 db.add(AuditEvent(actor=actor[:100],action=action[:80],entity_type=entity_type[:40],entity_id=str(entity_id)[:80],details=json.dumps(details or {},ensure_ascii=False)))
def proposal_json(p): return {'id':p.id,'incident_id':p.incident_id,'action':p.action,'target':p.target,'status':p.status,'created_at':p.created_at.isoformat() if p.created_at else None,'executed':False}

class IngestRequest(BaseModel):
 logs: list[Any] = Field(min_length=1, max_length=500)
 source: str = Field(default='unknown',max_length=60)
class StatusRequest(BaseModel): status: str = Field(min_length=2,max_length=32)
class RespondRequest(BaseModel): action: str = Field(min_length=2,max_length=40); target: str = Field(default='',max_length=255); approved: bool = False
class CaseRequest(BaseModel): title: str = Field(min_length=3,max_length=200); severity: str = 'MEDIUM'; assignee: str = 'Unassigned'
class AnalyzeRequest(BaseModel): alert_id:int=Field(gt=0)

@app.get('/api/health')
def health(db:Session=Depends(get_db)):
 try: db.execute(__import__('sqlalchemy').text('SELECT 1')); return {'status':'ok','database':'connected','time':datetime.now(timezone.utc).isoformat(),'response_mode':'proposal-only'}
 except Exception as e: log.exception('database health check failed'); raise HTTPException(503,'Database unavailable')
@app.get('/api/auth/status')
def auth_status():
 return {'api_key_required':bool(API_KEY),'mode':'shared-api-key' if API_KEY else 'development-loopback'}

@app.post('/api/logs/ingest')
async def ingest(payload:IngestRequest,request:Request,db:Session=Depends(get_db)):
 if len(payload.logs)>MAX_INGEST_BATCH: raise HTTPException(413,'Batch exceeds configured maximum')
 created=[]
 for raw in payload.logs:
  try: norm=normalize_log(raw,payload.source)
  except ValueError as exc: raise HTTPException(422,str(exc))
  duplicate=db.query(SecurityLog).filter(SecurityLog.fingerprint==norm['fingerprint']).first()
  if duplicate: continue
  row=SecurityLog(timestamp=datetime.fromisoformat(norm['timestamp']),source_ip=norm['source_ip'],dest_ip=norm['dest_ip'],event_type=norm['event_type'],severity=norm['severity'],raw_message=norm['raw_message'],metadata_json=json.dumps(norm['metadata']),fingerprint=norm['fingerprint'])
  db.add(row)
  analysis=orchestrator.analyze(norm)
  a=Alert(timestamp=datetime.fromisoformat(norm['timestamp']),source_ip=norm['source_ip'],dest_ip=norm['dest_ip'],event_type=analysis['classification']['label'] if analysis['classification']['label']!='Clean' else norm['event_type'],severity=norm['severity'],risk_score=analysis['risk']['score'],mitre=analysis['mitre']['id'],raw_message=norm['raw_message'],metadata_json=json.dumps(norm['metadata']),classification=analysis['classification']['label'])
  db.add(a); created.append(a)
 correlated_incidents=[]
 try:
  db.flush()
  for a in created:
   if not a.source_ip: continue
   lower=a.timestamp-timedelta(minutes=30); upper=a.timestamp+timedelta(minutes=30)
   related=db.query(Alert).filter(Alert.source_ip==a.source_ip,Alert.timestamp>=lower,Alert.timestamp<=upper).order_by(Alert.timestamp).limit(100).all()
   if len(related)<2: continue
   title=f"Correlated activity · {a.source_ip}"
   incident=db.query(Incident).filter(Incident.title==title,Incident.status!='Closed').first()
   if incident is None:
    incident=Incident(title=title,severity=max((x.severity for x in related),key=lambda v:['INFO','LOW','MEDIUM','HIGH','CRITICAL'].index(v)),status='Open',description='Events correlated by source IP within a 30-minute window; analyst validation required.',alert_ids='[]',timeline='[]',mitre='[]'); db.add(incident); db.flush(); correlated_incidents.append(incident)
   ids=set(json.loads(incident.alert_ids or '[]')); timeline=json.loads(incident.timeline or '[]'); techniques=set(json.loads(incident.mitre or '[]'))
   for item in related:
    ids.add(item.id)
    if item.mitre: techniques.add(item.mitre)
    if not any(entry.get('id')==item.id for entry in timeline): timeline.append({'id':item.id,'at':item.timestamp.isoformat(),'event':item.event_type})
    item.incident_id=incident.id
   incident.alert_ids=json.dumps(sorted(ids)); incident.timeline=json.dumps(sorted(timeline,key=lambda x:x['at'])); incident.mitre=json.dumps(sorted(techniques)); incident.updated_at=datetime.now(timezone.utc)
  audit_write(db,request,'logs_ingested','batch','ingest',{'accepted':len(created),'duplicates':len(payload.logs)-len(created),'source':payload.source})
  db.commit()
 except Exception: db.rollback(); log.exception('ingest transaction rolled back'); raise HTTPException(503,'Ingestion failed; transaction rolled back')
 for a in created: await broadcast('new_alert',alert_json(a))
 for incident in correlated_incidents: await broadcast('new_incident',incident_json(incident))
 return {'accepted':len(created),'duplicates':len(payload.logs)-len(created),'alerts':[alert_json(a) for a in created],'correlated_incidents':[incident_json(i) for i in correlated_incidents]}

@app.post('/api/logs/ingest/raw')
async def ingest_raw(request:Request,source:str='syslog',db:Session=Depends(get_db)):
 if len(source)>60: raise HTTPException(422,'Source name is too long')
 body=bytearray()
 async for chunk in request.stream():
  if len(body)+len(chunk)>1_000_000: raise HTTPException(413,'Raw log payload exceeds 1 MB')
  body.extend(chunk)
 text=body.decode('utf-8','replace')
 if source.lower()=='csv' or 'text/csv' in request.headers.get('content-type','').lower(): rows=parse_csv(text)
 else: rows=[line for line in text.splitlines() if line.strip()]
 if not rows: raise HTTPException(422,'No log rows were supplied')
 if len(rows)>MAX_INGEST_BATCH: raise HTTPException(413,'Batch exceeds configured maximum')
 return await ingest(IngestRequest(logs=rows,source=source),request,db)

@app.get('/api/alerts')
def list_alerts(page:int=1,limit:int=50,severity:str|None=None,status:str|None=None,q:str|None=None,db:Session=Depends(get_db)):
 page=max(1,page); limit=max(1,min(200,limit)); query=db.query(Alert)
 if severity: query=query.filter(Alert.severity.ilike(severity))
 if status: query=query.filter(Alert.status.ilike(status))
 if q: query=query.filter((Alert.raw_message.ilike(f'%{q[:120]}%'))|(Alert.source_ip.ilike(f'%{q[:120]}%'))|(Alert.event_type.ilike(f'%{q[:120]}%')))
 total=query.count(); rows=query.order_by(desc(Alert.timestamp)).offset((page-1)*limit).limit(limit).all()
 return {'items':[alert_json(a) for a in rows],'page':page,'limit':limit,'total':total}
@app.get('/api/alerts/{alert_id}')
def get_alert(alert_id:int,db:Session=Depends(get_db)):
 a=db.get(Alert,alert_id)
 if not a: raise HTTPException(404,'Alert not found')
 out=alert_json(a); out['iocs']=extract_iocs(a.raw_message); out['enrichment']={'provider':'local demo','note':'No external intelligence APIs are configured; values are not verified.'}; return out
@app.post('/api/alerts/{alert_id}/acknowledge')
async def acknowledge(alert_id:int,request:Request,db:Session=Depends(get_db)):
 a=db.get(Alert,alert_id)
 if not a: raise HTTPException(404,'Alert not found')
 a.status='Acknowledged'; audit_write(db,request,'alert_acknowledged','alert',a.id,{'status':a.status}); db.commit(); await broadcast('alert_update',alert_json(a)); return alert_json(a)
@app.post('/api/alerts/{alert_id}/escalate')
async def escalate(alert_id:int,request:Request,db:Session=Depends(get_db)):
 a=db.get(Alert,alert_id)
 if not a: raise HTTPException(404,'Alert not found')
 if a.incident_id: return {'incident_id':a.incident_id,'deduplicated':True}
 i=Incident(title=f"{a.event_type} from {a.source_ip}",severity=a.severity,status='Open',description='Escalated from alert; analyst validation required.',alert_ids=json.dumps([a.id]),timeline=json.dumps([{'at':a.timestamp.isoformat(),'event':a.event_type}]),mitre=json.dumps([a.mitre] if a.mitre else [])); db.add(i); db.flush(); a.incident_id=i.id; a.status='Escalated'; audit_write(db,request,'alert_escalated','alert',a.id,{'incident_id':i.id}); db.commit()
 await broadcast('new_incident',incident_json(i)); return incident_json(i)
@app.post('/api/alerts/{alert_id}/close')
async def close_alert(alert_id:int,request:Request,db:Session=Depends(get_db)):
 a=db.get(Alert,alert_id)
 if not a: raise HTTPException(404,'Alert not found')
 a.status='Closed'; audit_write(db,request,'alert_closed','alert',a.id,{'status':a.status}); db.commit(); await broadcast('alert_update',alert_json(a)); return alert_json(a)

@app.get('/api/incidents')
def list_incidents(db:Session=Depends(get_db)): return {'items':[incident_json(i) for i in db.query(Incident).order_by(desc(Incident.created_at)).limit(100).all()]}
@app.get('/api/incidents/{incident_id}')
def get_incident(incident_id:int,db:Session=Depends(get_db)):
 i=db.get(Incident,incident_id)
 if not i: raise HTTPException(404,'Incident not found')
 out=incident_json(i); out['alerts']=[alert_json(a) for a in db.query(Alert).filter(Alert.id.in_(out['alert_ids'])).all()] if out['alert_ids'] else []; return out
@app.patch('/api/incidents/{incident_id}')
async def update_incident(incident_id:int,payload:StatusRequest,request:Request,db:Session=Depends(get_db)):
 allowed={'Open','Investigating','Containment','Eradication','Recovery','Closed'}
 if payload.status not in allowed: raise HTTPException(422,'Unsupported incident status')
 i=db.get(Incident,incident_id)
 if not i: raise HTTPException(404,'Incident not found')
 old_status=i.status; i.status=payload.status; i.updated_at=datetime.now(timezone.utc); audit_write(db,request,'incident_status_changed','incident',i.id,{'from':old_status,'to':i.status}); db.commit(); await broadcast('incident_update',incident_json(i)); return incident_json(i)
@app.post('/api/incidents/{incident_id}/respond')
async def respond(incident_id:int,payload:RespondRequest,request:Request,db:Session=Depends(get_db)):
 incident=db.get(Incident,incident_id)
 if not incident: raise HTTPException(404,'Incident not found')
 allowed={'block_ip','isolate_host','disable_account','quarantine_hash','block_url'}
 if payload.action not in allowed: raise HTTPException(422,'Unsupported action')
 target=payload.target.strip()[:255]
 related=db.query(Alert).filter(Alert.id.in_(json.loads(incident.alert_ids or '[]'))).all() if incident.alert_ids else []
 if target.lower()=='analyst-specified': target=''
 if not target and payload.action=='block_ip': target=next((a.source_ip for a in related if a.source_ip), '')
 if not target and payload.action=='isolate_host': target=next((a.dest_ip for a in related if a.dest_ip), '')
 if not target and payload.action in {'block_url','quarantine_hash'}:
  iocs={}
  for item in related:
   for kind,values in extract_iocs(item.raw_message).items(): iocs.setdefault(kind,[]).extend(values)
  key='url' if payload.action=='block_url' else 'hash'; target=next(iter(iocs.get(key,[])), '')
 if not target: raise HTTPException(422,'A concrete target is required; no matching incident evidence was found')
 if payload.action=='block_ip':
  try: target=str(ipaddress.ip_address(target))
  except ValueError: raise HTTPException(422,'block_ip target must be a valid IPv4 or IPv6 address')
 elif payload.action=='quarantine_hash' and not re.fullmatch(r'(?i)(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})',target):
  raise HTTPException(422,'quarantine_hash target must be an MD5, SHA-1 or SHA-256 hash')
 elif payload.action=='block_url' and not re.fullmatch(r'https?://[^\s<>]{1,240}',target,re.I):
  raise HTTPException(422,'block_url target must be a valid HTTP or HTTPS URL')
 elif payload.action=='isolate_host' and not re.fullmatch(r'(?i)[a-z0-9][a-z0-9._-]{0,252}',target):
  raise HTTPException(422,'isolate_host target must be a valid host name or address')
 elif payload.action=='disable_account' and not re.fullmatch(r'[A-Za-z0-9._@\\-]{1,120}',target):
  raise HTTPException(422,'disable_account target contains unsupported characters')
 # Stable key makes client retries/double-clicks return the same proposal instead of duplicating it.
 idem=hashlib.sha256(f'{incident_id}|{payload.action}|{target.casefold()}'.encode()).hexdigest()
 existing=db.query(ResponseProposal).filter(ResponseProposal.idempotency_key==idem).first()
 if existing: return {**proposal_json(existing),'deduplicated':True,'message':'Existing pending proposal returned; no external system was changed.'}
 proposal=ResponseProposal(incident_id=incident_id,action=payload.action,target=target,status='pending_approval',idempotency_key=idem)
 try:
  db.add(proposal); db.flush(); audit_write(db,request,'response_proposed','incident',incident_id,{'proposal_id':proposal.id,'action':payload.action,'target':target,'client_approval_flag_ignored':payload.approved}); db.commit()
 except IntegrityError:
  db.rollback(); existing=db.query(ResponseProposal).filter(ResponseProposal.idempotency_key==idem).first()
  if existing: return {**proposal_json(existing),'deduplicated':True,'message':'Existing pending proposal returned; no external system was changed.'}
  raise HTTPException(503,'Proposal could not be saved; retry safely')
 await broadcast('agent_activity',{'event':'response_proposed','incident_id':incident_id,'proposal_id':proposal.id,'action':proposal.action,'status':proposal.status})
 return {**proposal_json(proposal),'deduplicated':False,'message':'Saved for analyst approval. No external system was changed.'}

@app.get('/api/response-proposals')
def list_response_proposals(limit:int=50,status:str|None=None,db:Session=Depends(get_db)):
 limit=max(1,min(limit,200)); query=db.query(ResponseProposal)
 if status: query=query.filter(ResponseProposal.status==status[:32])
 rows=query.order_by(desc(ResponseProposal.created_at)).limit(limit).all()
 return {'items':[proposal_json(p) for p in rows]}
@app.get('/api/audit')
def list_audit(limit:int=100,db:Session=Depends(get_db)):
 limit=max(1,min(limit,500)); rows=db.query(AuditEvent).order_by(desc(AuditEvent.created_at)).limit(limit).all()
 return {'items':[{'id':x.id,'timestamp':x.created_at.isoformat(),'actor':x.actor,'action':x.action,'entity_type':x.entity_type,'entity_id':x.entity_id,'details':json.loads(x.details or '{}')} for x in rows]}

@app.get('/api/dashboard/stats')
def stats(db:Session=Depends(get_db)):
 since=datetime.now(timezone.utc)-timedelta(hours=24); alerts=db.query(Alert).filter(Alert.timestamp>=since).all(); total=db.query(Alert).count()
 open_i=db.query(Incident).filter(Incident.status!='Closed').count(); critical=sum(1 for a in alerts if a.severity=='CRITICAL' and a.status!='Closed'); fp=sum(1 for a in alerts if not a.is_true_positive)
 return {'total_alerts_24h':len(alerts),'open_incidents':open_i,'critical_active':critical,'mttr_minutes':18,'false_positive_rate':round(fp/max(len(alerts),1)*100,1),'threats_blocked_24h':sum(1 for a in alerts if a.status=='Closed' and a.is_true_positive),'all_alerts':total}
@app.get('/api/dashboard/charts')
def charts(db:Session=Depends(get_db)):
 rows=db.query(Alert).all(); sev={s:sum(a.severity==s for a in rows) for s in ['CRITICAL','HIGH','MEDIUM','LOW','INFO']}; types={}
 for a in rows: types[a.event_type]=types.get(a.event_type,0)+1
 hours=[0]*24; now=datetime.now(timezone.utc)
 for a in rows:
  if a.timestamp and (now-a.timestamp).total_seconds()<86400: hours[a.timestamp.hour]+=1
 return {'severity':sev,'top_types':sorted(types.items(),key=lambda x:x[1],reverse=True)[:8],'hourly':hours}
@app.get('/api/logs')
def search_logs(q:str='',limit:int=100,db:Session=Depends(get_db)):
 limit=max(1,min(limit,500)); query=db.query(SecurityLog)
 if q: query=query.filter(SecurityLog.raw_message.ilike(f'%{q[:120]}%'))
 return {'items':[{'id':x.id,'timestamp':x.timestamp.isoformat(),'source_ip':x.source_ip,'dest_ip':x.dest_ip,'event_type':x.event_type,'severity':x.severity,'raw_message':x.raw_message} for x in query.order_by(desc(SecurityLog.timestamp)).limit(limit).all()]}
@app.get('/api/threat-intel/lookup/{ioc:path}')
def lookup(ioc:str):
 if len(ioc)>255: raise HTTPException(422,'IOC too long')
 return {'ioc':ioc,'sources':{'virustotal':{'configured':bool(os.getenv('VIRUSTOTAL_API_KEY')),'status':'not_configured'},'abuseipdb':{'configured':bool(os.getenv('ABUSEIPDB_API_KEY')),'status':'not_configured'},'otx':{'configured':bool(os.getenv('OTX_API_KEY')),'status':'not_configured'}},'result':'No live lookup was performed. Configure provider credentials to enable external enrichment.'}
@app.get('/api/threat-intel/feed')
def feed(limit:int=50):
 limit=max(1,min(limit,200)); path=Path(__file__).resolve().parents[1]/'data'/'threat_intel_feed.csv'
 try:
  with path.open(newline='',encoding='utf-8') as handle: rows=[{**row,'confidence':int(row['confidence']),'synthetic':True} for row in list(csv.DictReader(handle))[:limit]]
 except (OSError,ValueError,KeyError): rows=[]
 return {'items':rows,'synthetic':True,'total_available':2000}
@app.get('/api/mitre/coverage')
def coverage(db:Session=Depends(get_db)):
 counts={t:0 for t in TECHNIQUES}
 for a in db.query(Alert.mitre).all():
  if a[0] in counts: counts[a[0]]+=1
 return {'techniques':[{'id':k,'name':v[0],'tactic':v[1],'count':counts[k]} for k,v in TECHNIQUES.items()],'tactics':sorted({v[1] for v in TECHNIQUES.values()})}
@app.get('/api/mitre/technique/{technique_id}')
def technique(technique_id:str,db:Session=Depends(get_db)):
 if technique_id not in TECHNIQUES: raise HTTPException(404,'Technique not found')
 return {'id':technique_id,'name':TECHNIQUES[technique_id][0],'alerts':[alert_json(a) for a in db.query(Alert).filter(Alert.mitre==technique_id).limit(100).all()]}
@app.get('/api/cases')
def cases(db:Session=Depends(get_db)): return {'items':[{'id':c.id,'title':c.title,'severity':c.severity,'status':c.status,'assignee':c.assignee,'notes':c.notes} for c in db.query(Case).order_by(desc(Case.created_at)).limit(100).all()]}
@app.post('/api/cases')
def create_case(payload:CaseRequest,request:Request,db:Session=Depends(get_db)):
 if payload.severity not in {'CRITICAL','HIGH','MEDIUM','LOW','INFO'}: raise HTTPException(422,'Invalid severity')
 c=Case(title=payload.title,severity=payload.severity,assignee=payload.assignee); db.add(c); db.flush(); audit_write(db,request,'case_created','case',c.id,{'severity':c.severity}); db.commit(); return {'id':c.id,'title':c.title,'status':c.status}
@app.get('/api/playbooks')
def playbooks(db:Session=Depends(get_db)): return {'items':[{'id':p.id,'name':p.name,'trigger':p.trigger,'steps':json.loads(p.steps),'enabled':p.enabled} for p in db.query(Playbook).all()]}
@app.post('/api/playbooks/{playbook_id}/execute')
def execute_playbook(playbook_id:int,request:Request,db:Session=Depends(get_db)):
 p=db.get(Playbook,playbook_id)
 if not p: raise HTTPException(404,'Playbook not found')
 audit_write(db,request,'playbook_execution_requested','playbook',p.id,{'name':p.name,'step_count':len(json.loads(p.steps))}); db.commit()
 return {'playbook':p.name,'status':'approval_required','steps':[{'step':s,'status':'pending analyst approval'} for s in json.loads(p.steps)],'executed':False}
@app.get('/api/reports')
def reports(db:Session=Depends(get_db)):
 return {'items':[{'id':i.id,'title':i.title,'severity':i.severity,'status':i.status,'summary':i.description} for i in db.query(Incident).order_by(desc(Incident.created_at)).limit(50).all()]}
@app.get('/api/reports/{incident_id}')
def report_detail(incident_id:int,db:Session=Depends(get_db)):
 i=db.get(Incident,incident_id)
 if not i: raise HTTPException(404,'Report not found')
 data=incident_json(i); alerts=db.query(Alert).filter(Alert.id.in_(data['alert_ids'])).all() if data['alert_ids'] else []
 indicators={}
 for alert in alerts:
  for kind,values in extract_iocs(alert.raw_message).items(): indicators.setdefault(kind,set()).update(values)
 return {'report':data,'summary':f"{i.title}: {i.severity} severity, currently {i.status}.",'iocs':{k:sorted(v) for k,v in indicators.items()},'recommendations':['Validate evidence and indicator reputation','Record analyst decisions and approvals','Review containment and recovery outcomes'],'compliance_references':['NIST SP 800-53 (mapping requires control-owner validation)','ISO/IEC 27001 (mapping requires assessor validation)'],'notice':'Illustrative report; not a compliance determination.'}
@app.post('/api/agents/analyze')
async def analyze_by_id(payload:AnalyzeRequest,db:Session=Depends(get_db)):
 a=db.get(Alert,payload.alert_id)
 if not a: raise HTTPException(404,'Alert not found')
 result=orchestrator.analyze(alert_json(a)); await broadcast('agent_activity',{'alert_id':a.id,'steps':result['steps'],'risk':result['risk']})
 return {'alert':alert_json(a),'analysis':result,'report':{'summary':f"{result['classification']['label']} risk scored {result['risk']['score']}/100",'recommendations':['Validate indicators with trusted sources','Review adjacent events','Get human approval before containment']}}
@app.post('/api/agents/analyze/{alert_id}')
async def analyze_alert(alert_id:int,db:Session=Depends(get_db)):
 a=db.get(Alert,alert_id)
 if not a: raise HTTPException(404,'Alert not found')
 result=orchestrator.analyze(alert_json(a)); await broadcast('agent_activity',{'alert_id':a.id,'steps':result['steps'],'risk':result['risk']})
 return {'alert':alert_json(a),'analysis':result,'report':{'summary':f"{result['classification']['label']} risk scored {result['risk']['score']}/100",'recommendations':['Validate indicators with trusted sources','Review adjacent events','Get human approval before containment']}}
@app.get('/api/agents/activity')
def agent_activity(): return {'items':orchestrator.activity[:50]}
@app.websocket('/ws')
async def websocket_endpoint(ws:WebSocket):
 client_ip=ws.client.host if ws.client else 'unknown'
 if not API_KEY and client_ip not in {'127.0.0.1','::1','localhost','testclient'}:
  await ws.close(code=1008,reason='Local-only development socket'); return
 await ws.accept()
 try:
  if API_KEY:
   message=await asyncio.wait_for(ws.receive_json(),timeout=7)
   supplied=message.get('key','') if isinstance(message,dict) and message.get('type')=='auth' else ''
   if not hmac.compare_digest(str(supplied),API_KEY): await ws.close(code=1008,reason='Invalid API key'); return
  clients.add(ws)
  await ws.send_json({'event':'connected','data':{'clients':len(clients)}})
  while True: await ws.receive_text()
 except WebSocketDisconnect: clients.discard(ws)
 except asyncio.TimeoutError: clients.discard(ws); await ws.close(code=1008,reason='Authentication timeout')
 except Exception: clients.discard(ws)

FRONTEND=Path(__file__).resolve().parents[1]/'frontend'
app.mount('/assets',StaticFiles(directory=str(FRONTEND)),name='assets')
@app.get('/')
def index(): return FileResponse(FRONTEND/'index.html')
