from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    device_label = Column(String(120), unique=True, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    scans = relationship("ScanHistory", back_populates="user")


class ModelInformation(Base):
    __tablename__ = "model_information"
    id = Column(Integer, primary_key=True, index=True)
    module = Column(String(32), nullable=False)
    model_version = Column(String(64), unique=True, nullable=False)
    algorithm = Column(String(120), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class ScanHistory(Base):
    __tablename__ = "scan_history"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    module = Column(String(32), nullable=False, index=True)
    source_label = Column(String(200), nullable=False)
    redacted_preview = Column(String(260), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    user = relationship("User", back_populates="scans")
    result = relationship("DetectionResult", back_populates="scan", uselist=False, cascade="all, delete-orphan")


class DetectionResult(Base):
    __tablename__ = "detection_results"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scan_history.id", ondelete="CASCADE"), unique=True)
    prediction_label = Column(String(120), nullable=False)
    risk_category = Column(String(32), nullable=False)
    calibrated_score = Column(Float, nullable=False)
    model_version = Column(String(64), nullable=False)
    indicators_json = Column(Text, nullable=False)
    scan = relationship("ScanHistory", back_populates="result")


class Feedback(Base):
    __tablename__ = "feedback"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scan_history.id", ondelete="CASCADE"), nullable=False)
    user_label = Column(String(64), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class ProtectionEvent(Base):
    __tablename__ = "protection_events"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scan_history.id", ondelete="CASCADE"), nullable=False)
    action_taken = Column(String(32), nullable=False)
    auto_blocked = Column(Boolean, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
