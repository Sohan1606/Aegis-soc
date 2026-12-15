import uuid
from fastapi.testclient import TestClient
from backend.app import app

def test_health_and_dashboard():
 with TestClient(app) as client:
  assert client.get('/api/health').status_code==200
  assert 'total_alerts_24h' in client.get('/api/dashboard/stats').json()
  assert client.get('/api/alerts?limit=5').status_code==200
  assert client.get('/api/auth/status').json()['mode'] in {'development-loopback','shared-api-key'}
  with client.websocket_connect('/ws') as ws:
   assert ws.receive_json()['event']=='connected'

def test_raw_cef_ingestion():
 with TestClient(app) as client:
  marker=uuid.uuid4().hex
  cef=f'CEF:0|Vendor|Product|1|Brute Force|SSH failed login|8|src=198.51.100.44 dst=10.0.0.4 msg=marker-{marker}'
  response=client.post('/api/logs/ingest/raw?source=cef',content=cef,headers={'Content-Type':'text/plain'})
  assert response.status_code==200 and response.json()['accepted']==1
  assert response.json()['alerts'][0]['source_ip']=='198.51.100.44'

def test_ingest_and_approval_gate():
 with TestClient(app) as client:
  marker=uuid.uuid4().hex
  res=client.post('/api/logs/ingest',json={'source':'test','logs':[{'source_ip':'192.0.2.99','event_type':'failed ssh login','severity':'HIGH','message':'test login failure '+marker}]})
  assert res.status_code==200 and res.json()['accepted']==1
  alert_id=res.json()['alerts'][0]['id']
  assert client.post(f'/api/alerts/{alert_id}/acknowledge').status_code==200
  incident=client.post(f'/api/alerts/{alert_id}/escalate')
  assert incident.status_code==200
  incident_id=incident.json().get('id',incident.json().get('incident_id'))
  proposal=client.post(f'/api/incidents/{incident_id}/respond',json={'action':'block_ip','target':'192.0.2.99','approved':True})
  assert proposal.status_code==200 and proposal.json()['executed'] is False
  assert proposal.json()['status']=='pending_approval'
  retry=client.post(f'/api/incidents/{incident_id}/respond',json={'action':'block_ip','target':'192.0.2.99','approved':False})
  assert retry.status_code==200 and retry.json()['deduplicated'] is True
  assert retry.json()['id']==proposal.json()['id']
  audit=client.get('/api/audit?limit=20').json()['items']
  assert any(entry['action']=='response_proposed' for entry in audit)
  assert client.get('/api/response-proposals').json()['items']
  bad=client.post(f'/api/incidents/{incident_id}/respond',json={'action':'block_ip','target':'not-an-ip'})
  assert bad.status_code==422
