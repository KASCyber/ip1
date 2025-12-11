from . import db
from datetime import datetime
from sqlalchemy import TIMESTAMP, Column, Integer, String, Text, Boolean, ForeignKey
from sqlalchemy.orm import relationship


class User(db.Model):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    email = Column(String(255), unique=True, nullable=False)
    # for restricting abuse
    api_key = Column(String(64), unique=True, nullable=True)
    free_scan_used = Column(Boolean, default=False)  # track free scan usage

    scans = relationship("DomainScan", back_populates="user")

    def __repr__(self):
        return f"<User {self.email}>"


class DomainScan(db.Model):
    __tablename__ = "domain_scans"

    id = Column(Integer, primary_key=True)
    domain = Column(String(255), nullable=False)
    result = Column(Text, nullable=True)  # JSON dump
    status = Column(String(50), default="pending")
    # pending, running, completed, failed

    # True = user-triggered, False = background
    priority = Column(Boolean, default=False)
    scan_position = Column(Integer, nullable=True)  # for resume after restart

    user_id = Column(Integer, ForeignKey("users.id"),
                     nullable=True)  # null = system scan
    user = relationship("User", back_populates="scans")

    created_at = Column(
        TIMESTAMP, server_default=db.func.now(), nullable=False)
    updated_at = Column(TIMESTAMP, server_default=db.func.now(),
                        onupdate=db.func.now(), nullable=False)

    def __repr__(self):
        return f"<DomainScan {self.domain} [{self.status}]>"


class ScanHistory(db.Model):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True)
    domain = Column(String(255), nullable=False)
    result = Column(Text, nullable=False)
    scanned_at = Column(
        TIMESTAMP, server_default=db.func.now(), nullable=False)

    def __repr__(self):
        return f"<ScanHistory {self.domain} @ {self.scanned_at}>"


class ScanCache(db.Model):
    __tablename__ = "scan_cache"

    id = Column(Integer, primary_key=True)
    domain = Column(String(255), nullable=False, unique=True)
    result = Column(Text, nullable=False)
    cached_at = Column(TIMESTAMP, server_default=db.func.now(), nullable=False)

    def __repr__(self):
        return f"<ScanCache {self.domain} cached @ {self.cached_at}>"
