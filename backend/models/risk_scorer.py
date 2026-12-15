def score_risk(classification_confidence=.5, anomaly_score=0, reputation=0, asset_criticality=.5, mitre_severity=.5, historical_frequency=.2):
    factors={'classification':round(max(0,min(1,classification_confidence))*25,2),'anomaly':round(max(0,min(1,anomaly_score))*20,2),'reputation':round(max(0,min(1,reputation))*20,2),'asset_criticality':round(max(0,min(1,asset_criticality))*15,2),'mitre_stage':round(max(0,min(1,mitre_severity))*10,2),'history':round(max(0,min(1,historical_frequency))*10,2)}
    score=round(sum(factors.values()),1)
    return {'score':score,'tier':'Critical' if score>85 else 'High' if score>=70 else 'Medium' if score>=40 else 'Low','breakdown':factors}
