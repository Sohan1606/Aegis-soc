class TriageAgent:
 def run(self, classification, risk): return 'True Positive' if classification!='Clean' and risk>=40 else 'Needs Investigation' if risk>=25 else 'False Positive'
