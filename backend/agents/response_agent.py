class ResponseAgent:
 def propose(self, threat, iocs, severity): return {'approval_required':True,'executed':False,'actions':[{'action':'review_indicators','values':sum(len(v) for v in iocs.values()),'status':'proposed'}],'warning':'This demo never executes firewall, IAM, or endpoint changes.'}
