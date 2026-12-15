from backend.models.risk_scorer import score_risk

def test_risk_breakdown_and_bounds():
 r=score_risk(1,1,1,1,1,1); assert r['score']==100 and r['tier']=='Critical' and len(r['breakdown'])==6
 r=score_risk(-3,0,0,0,0,0); assert r['score']==0 and r['tier']=='Low'
