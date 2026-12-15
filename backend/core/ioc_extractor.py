import re, ipaddress
PATTERNS={'hash':r'(?i)\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b','cve':r'(?i)\bCVE-\d{4}-\d{4,7}\b','mitre':r'\bT\d{4}(?:\.\d{3})?\b','email':r'\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b','url':r'(?i)\b(?:https?://|hxxps?://)[^\s<>\"\']+','domain':r'(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b'}
def extract_iocs(text):
    text=str(text or '').replace('[.]','.').replace('(.)','.').replace('hxxp','http')
    found={k:set(re.findall(p,text)) for k,p in PATTERNS.items()}
    for candidate in re.findall(r'(?<![\w])(?:\d{1,3}\.){3}\d{1,3}(?![\w])|(?<![\w])[0-9a-fA-F:]{3,39}:[0-9a-fA-F:]{2,39}(?![\w])',text):
        try: found.setdefault('ip',set()).add(str(ipaddress.ip_address(candidate)))
        except ValueError: pass
    # URLs should not be duplicated as domains; URL values keep punctuation trimmed.
    found['url']={x.rstrip('.,;)]}') for x in found['url']}
    return {k:sorted(v) for k,v in found.items() if v}
