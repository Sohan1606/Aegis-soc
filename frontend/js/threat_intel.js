// Threat-intelligence provider status and lookup are exposed by the API; live providers are opt-in.
window.AegisIntel={lookup:ioc=>fetch('/api/threat-intel/lookup/'+encodeURIComponent(ioc)).then(r=>r.json()),feed:()=>fetch('/api/threat-intel/feed').then(r=>r.json())};
