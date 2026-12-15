from backend.core.log_parser import normalize_log

def test_json_normalization():
 row=normalize_log({'timestamp':'2026-12-14T12:00:00Z','src_ip':'192.0.2.1','dst_ip':'10.0.0.2','event':'login failure','severity':'WARNING'},'auth')
 assert row['source_ip']=='192.0.2.1' and row['severity']=='MEDIUM' and row['event_type']=='login failure'
def test_raw_log_and_bad_timestamp():
 row=normalize_log('plain raw message','syslog'); assert row['raw_message']=='plain raw message' and row['timestamp']
def test_reject_non_object():
 import pytest
 with pytest.raises(ValueError): normalize_log(42)
