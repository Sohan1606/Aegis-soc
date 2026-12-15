// Interactive technique coverage grid is implemented in app.js.
window.AegisMitre={coverage:()=>fetch('/api/mitre/coverage').then(r=>r.json())};
