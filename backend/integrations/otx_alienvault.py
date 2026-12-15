from .mock import lookup as mock_lookup
def lookup(ioc,api_key=None):
 if not api_key:return mock_lookup(ioc,'otx')
 return {'ioc':ioc,'provider':'otx','configured':True,'status':'not_implemented_for_safety','note':'No external request was sent.'}
