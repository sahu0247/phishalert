from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime, Boolean
from database import Base

class DomainList(Base):
    """
    Stores whitelist (always trusted) and blacklist (always blocked) domains.
    """
    __tablename__ = "domain_list"

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String, unique=True, index=True, nullable=False)
    list_type = Column(String, nullable=False)  # 'whitelist' or 'blacklist'
    reason = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class ScanLog(Base):
    """
    Chronological log of URLs checked by the browser extension or backend.
    """
    __tablename__ = "scan_logs"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(String, nullable=False)
    domain = Column(String, index=True, nullable=False)
    score = Column(Float, nullable=False)  # Safety risk score between 0.0 (Safe) and 1.0 (Dangerous)
    status = Column(String, nullable=False)  # 'safe', 'suspicious', 'dangerous'
    reason = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class ReportedSite(Base):
    """
    User-submitted reports of malicious websites.
    """
    __tablename__ = "reported_sites"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(String, nullable=False)
    domain = Column(String, index=True, nullable=False)
    reason = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
