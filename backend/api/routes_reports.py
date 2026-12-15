"""Report serialization helpers. Report listing is served by backend.app."""
def incident_summary(incident):
 return {'id':incident.id,'title':incident.title,'severity':incident.severity,'status':incident.status,'summary':incident.description}
