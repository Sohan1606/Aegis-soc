class AnomalyDetector:
 """Robust baseline anomaly score; train() learns per-feature mean/std from supplied vectors."""
 def __init__(self): self.mean=[]; self.std=[]; self.threshold=2.8
 def train(self, vectors):
  if not vectors: return False
  import statistics
  cols=list(zip(*vectors)); self.mean=[statistics.fmean(c) for c in cols]; self.std=[max(statistics.pstdev(c),1e-6) for c in cols]; return True
 def predict(self, vector):
  if not self.mean or len(vector)!=len(self.mean):
   vals=[float(x or 0) for x in vector]; raw=min(1,sum(abs(x)>3 for x in vals)/max(1,len(vals)))
  else:
   z=[abs((float(x)-m)/s) for x,m,s in zip(vector,self.mean,self.std)]; raw=min(1,sum(max(0,x-self.threshold) for x in z)/(len(z)*5))
  return {'score':round(raw,3),'is_anomaly':raw>=.35}
