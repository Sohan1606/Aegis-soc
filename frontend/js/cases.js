// Case management API client helpers.
window.AegisCases={list:()=>fetch('/api/cases').then(r=>r.json()),create:payload=>fetch('/api/cases',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}).then(r=>r.json())};
