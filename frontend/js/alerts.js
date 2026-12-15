// Alert table, filtering, acknowledgement and escalation handlers are implemented in app.js.
window.AegisAlerts={list:(query='')=>fetch('/api/alerts?q='+encodeURIComponent(query)).then(r=>r.json())};
