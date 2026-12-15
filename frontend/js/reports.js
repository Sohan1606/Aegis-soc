// Report list client; report generation is deterministic and does not claim external compliance certification.
window.AegisReports={list:()=>fetch('/api/reports').then(r=>r.json())};
