class ConnectionManager:
 def __init__(self): self.active=set()
 async def connect(self,ws): await ws.accept(); self.active.add(ws)
 def disconnect(self,ws): self.active.discard(ws)
 async def broadcast(self,event,data):
  stale=[]
  for ws in tuple(self.active):
   try: await ws.send_json({'event':event,'data':data})
   except Exception: stale.append(ws)
  for ws in stale:self.disconnect(ws)
