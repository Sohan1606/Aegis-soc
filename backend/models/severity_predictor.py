class SeverityPredictor:
 def predict(self, score, current='INFO'):
  sev='CRITICAL' if score>=86 else 'HIGH' if score>=70 else 'MEDIUM' if score>=40 else 'LOW' if score>=15 else 'INFO'
  return {'severity':sev,'confidence':round(min(.99,.62+abs(score-50)/140),2)}
