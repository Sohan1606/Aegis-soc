import importlib
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

module=importlib.import_module('backend.app')

def test_shared_key_guards_api_and_websocket(monkeypatch):
 monkeypatch.setattr(module,'API_KEY','test-only-key-that-is-not-a-real-secret')
 with TestClient(module.app) as client:
  assert client.get('/api/auth/status').json()['api_key_required'] is True
  assert client.get('/api/dashboard/stats').status_code==401
  assert client.get('/api/dashboard/stats',headers={'X-API-Key':'test-only-key-that-is-not-a-real-secret'}).status_code==200
  with client.websocket_connect('/ws') as ws:
   ws.send_json({'type':'auth','key':'incorrect'})
   with pytest.raises(WebSocketDisconnect):
    ws.receive_json()
  with client.websocket_connect('/ws') as ws:
   ws.send_json({'type':'auth','key':'test-only-key-that-is-not-a-real-secret'})
   assert ws.receive_json()['event']=='connected'
