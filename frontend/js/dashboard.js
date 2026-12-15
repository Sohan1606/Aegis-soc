// Dashboard rendering helpers are implemented in app.js to keep the no-framework SPA dependency-free.
window.AegisDashboard={refresh:()=>fetch('/api/dashboard/stats').then(r=>{if(!r.ok)throw Error('Dashboard API unavailable');return r.json()})};
