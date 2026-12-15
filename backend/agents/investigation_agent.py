class InvestigationAgent:
 def investigate(self, threat, iocs): return {'assessment':'Needs human review','confidence':0.68,'reasoning':f"Classification: {threat}; IOC count: {sum(len(v) for v in iocs.values())}. Mock intelligence is not proof of compromise."}
