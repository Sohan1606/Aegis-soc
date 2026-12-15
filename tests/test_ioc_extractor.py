from backend.core.ioc_extractor import extract_iocs

def test_extract_and_defang():
 r=extract_iocs('Contact a@sample.test at hxxps://evil[.]example/path T1110 CVE-2024-1234 192.0.2.8 '+'a'*64)
 assert '192.0.2.8' in r['ip']; assert 'T1110' in r['mitre']; assert 'CVE-2024-1234' in r['cve']; assert 'a'*64 in r['hash']; assert any('evil.example' in u for u in r['url'])
