from .mock import lookup as mock_lookup
def lookup(cve): return mock_lookup(cve,'nvd-cve')
