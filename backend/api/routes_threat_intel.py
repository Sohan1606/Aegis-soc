"""Threat-intelligence endpoint helpers; only mock/unconfigured results are provided."""
def provider_state(api_key): return {'configured':bool(api_key),'live_lookup_enabled':False,'verdict':'unknown'}
