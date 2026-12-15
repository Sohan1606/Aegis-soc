// Incident lifecycle and approval-gated response handlers are implemented in app.js.
window.AegisIncidents={list:()=>fetch('/api/incidents').then(r=>r.json())};
