// Playbook review UI never executes real containment actions; server routes return approval-gated proposals.
window.AegisPlaybooks={list:()=>fetch('/api/playbooks').then(r=>r.json()),review:id=>fetch('/api/playbooks/'+id+'/execute',{method:'POST'}).then(r=>r.json())};
