// Search and export tools are implemented in app.js.
window.AegisLogs={search:q=>fetch('/api/logs?q='+encodeURIComponent(q)).then(r=>r.json())};
