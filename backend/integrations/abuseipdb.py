from .mock import lookup as mock_lookup
def lookup(ip,api_key=None):
 if not api_key:return mock_lookup(ip,'abuseipdb')
 return {'ioc':ip,'provider':'abuseipdb','configured':True,'status':'not_implemented_for_safety','note':'No external request was sent.'}
