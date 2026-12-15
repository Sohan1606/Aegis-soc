from backend.core.correlation_engine import correlate

def test_entity_time_correlation():
 rows=[{'timestamp':'2026-01-01T00:00:00+00:00','source_ip':'192.0.2.1'},{'timestamp':'2026-01-01T00:02:00+00:00','source_ip':'192.0.2.1'},{'timestamp':'2026-01-01T00:40:00+00:00','source_ip':'192.0.2.1'}]
 out=correlate(rows,5); assert len(out)==1 and len(out[0]['events'])==2
