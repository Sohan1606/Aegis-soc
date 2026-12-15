// The live WebSocket client with capped exponential reconnect is initialized by app.js.
window.AegisSocket={connect:()=>new WebSocket(`${location.protocol==='https:'?'wss:':'ws:'}//${location.host}/ws`)};
