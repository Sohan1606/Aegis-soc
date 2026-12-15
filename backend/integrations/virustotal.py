from .mock import lookup as mock_lookup
def lookup(ioc,api_key=None):
 if not api_key:return mock_lookup(ioc,'virustotal')
 return {'ioc':ioc,'provider':'virustotal','configured':True,'status':'not_implemented_for_safety','note':'Provider calls are not made in the local demo.'}
