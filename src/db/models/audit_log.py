from sqlalchemy import Column, Integer, String, DateTime, Text, Index
from datetime import datetime
from ..database import Base


class AuditLogDB(Base):
    """Audit log database model for tracking all operations."""

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    task_type = Column(String(50), nullable=False, index=True)
    operator = Column(String(100), nullable=True)
    action = Column(String(100), nullable=False, index=True)
    entity_type = Column(String(50), nullable=True)
    entity_id = Column(String(50), nullable=True)
    details = Column(Text, nullable=True)
    before_state = Column(Text, nullable=True)
    after_state = Column(Text, nullable=True)
    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(255), nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (
        Index("idx_task_action", "task_type", "action"),
        Index("idx_entity", "entity_type", "entity_id"),
    )

    def __repr__(self):
        return f"<AuditLogDB(id={self.id}, task_type={self.task_type}, action={self.action}, timestamp={self.timestamp})>"

    def to_dict(self):
        return {
            "id": self.id,
            "task_type": self.task_type,
            "operator": self.operator,
            "action": self.action,
            "entity_type": self.entity_type,
            "entity_id": self.entity_id,
            "details": self.details,
            "before_state": self.before_state,
            "after_state": self.after_state,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }