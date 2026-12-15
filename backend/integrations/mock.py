"""Safe deterministic local enrichment response. Never implies a live lookup occurred."""
def lookup(ioc,kind='unknown'):
 return {'ioc':ioc,'kind':kind,'provider':'local-mock','configured':False,'reputation_score':0,'verdict':'unknown','note':'Live reputation was not checked.'}
