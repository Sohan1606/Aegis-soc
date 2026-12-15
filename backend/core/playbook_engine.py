import json
class PlaybookEngine:
 def __init__(self,playbook_dir): self.playbook_dir=playbook_dir
 def load(self,name):
  import pathlib
  path=pathlib.Path(self.playbook_dir)/(name+'.json')
  if path.parent.resolve()!=pathlib.Path(self.playbook_dir).resolve() or not path.is_file(): raise ValueError('Unknown playbook')
  data=json.loads(path.read_text()); return data
 def propose(self,name,context):
  playbook=self.load(name)
  return {'name':playbook.get('name',name),'steps':[{'name':s,'status':'pending_approval'} for s in playbook.get('steps',[])],'executed':False,'context_keys':sorted(context.keys())}
