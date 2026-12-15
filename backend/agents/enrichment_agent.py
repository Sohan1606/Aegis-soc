class EnrichmentAgent:
 def enrich(self, iocs): return {'provider':'local-mock','available':True,'note':'External provider credentials not configured; reputation values are illustrative only.','indicators':[{'value':v,'type':k,'reputation_score':35 if k in ('ip','hash','url') else 0} for k,vs in iocs.items() for v in vs]}
