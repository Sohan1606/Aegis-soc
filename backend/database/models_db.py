from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Float, DateTime, Text, Boolean, Index
from backend.database.db import Base

def utcnow(): return datetime.now(timezone.utc)
class Alert(Base):
    __tablename__ = 'alerts'
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, index=True)
    source_ip = Column(String(64), index=True); dest_ip = Column(String(64), default='')
    event_type = Column(String(80), index=True); severity = Column(String(16), index=True)
    status = Column(String(24), default='Open', index=True); risk_score = Column(Float, default=0)
    mitre = Column(String(16), default=''); raw_message = Column(Text, default='')
    metadata_json = Column(Text, default='{}'); classification = Column(String(80), default='Clean')
    is_true_positive = Column(Boolean, default=True); incident_id = Column(Integer, nullable=True, index=True)
class Incident(Base):
    __tablename__ = 'incidents'
    id = Column(Integer, primary_key=True); title = Column(String(200)); severity = Column(String(16), index=True)
    status = Column(String(32), default='Open', index=True); description = Column(Text, default='')
    created_at = Column(DateTime(timezone=True), default=utcnow); updated_at = Column(DateTime(timezone=True), default=utcnow)
    alert_ids = Column(Text, default='[]'); timeline = Column(Text, default='[]'); mitre = Column(Text, default='[]')
class SecurityLog(Base):
    __tablename__ = 'logs'
    id = Column(Integer, primary_key=True); timestamp = Column(DateTime(timezone=True), default=utcnow, index=True)
    source_ip = Column(String(64), default=''); dest_ip = Column(String(64), default=''); event_type = Column(String(80), default='Unknown')
    severity = Column(String(16), default='INFO'); raw_message = Column(Text, default=''); metadata_json = Column(Text, default='{}'); fingerprint = Column(String(64), index=True)
class Case(Base):
    __tablename__ = 'cases'
    id = Column(Integer, primary_key=True); title = Column(String(200)); severity = Column(String(16)); status = Column(String(32), default='Open')
    assignee = Column(String(100), default='Unassigned'); notes = Column(Text, default=''); audit = Column(Text, default='[]'); created_at = Column(DateTime(timezone=True), default=utcnow)
class Playbook(Base):
    __tablename__ = 'playbooks'
    id = Column(Integer, primary_key=True); name = Column(String(120), unique=True); trigger = Column(String(80)); steps = Column(Text); enabled = Column(Boolean, default=True)
class IOC(Base):
    __tablename__ = 'iocs'
    id = Column(Integer, primary_key=True); value = Column(String(255), unique=True, index=True); kind = Column(String(24)); score = Column(Float, default=0); details = Column(Text, default='{}'); first_seen = Column(DateTime(timezone=True), default=utcnow)
class AuditEvent(Base):
    """Append-only through application routes; a database administrator can still alter local SQLite data."""
    __tablename__ = 'audit_events'
    id = Column(Integer, primary_key=True); created_at = Column(DateTime(timezone=True), default=utcnow, index=True)
    actor = Column(String(100), default='unknown'); action = Column(String(80), index=True)
    entity_type = Column(String(40)); entity_id = Column(String(80), default=''); details = Column(Text, default='{}')
class ResponseProposal(Base):
    __tablename__ = 'response_proposals'
    id = Column(Integer, primary_key=True); incident_id = Column(Integer, index=True); action = Column(String(40))
    target = Column(String(255)); status = Column(String(32), default='pending_approval', index=True)
    idempotency_key = Column(String(64), unique=True, index=True); created_at = Column(DateTime(timezone=True), default=utcnow, index=True)
Index('ix_alert_timestamp_status', Alert.timestamp, Alert.status)
