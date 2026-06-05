from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey, Index
from datetime import datetime
from ..database import Base


class SBOMRecordDB(Base):
    """SBOM record database model for storing parsed SBOM documents."""

    __tablename__ = "sbom_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    vendor_id = Column(Integer, ForeignKey("vendors.id", ondelete="CASCADE"), nullable=False, index=True)
    format = Column(String(20), nullable=False, index=True)
    file_name = Column(String(255), nullable=True)
    raw_content = Column(Text, nullable=True)
    parsed_json = Column(Text, nullable=True)
    component_count = Column(Integer, default=0)
    validation_status = Column(String(20), default="unknown")
    validation_message = Column(Text, nullable=True)
    submitted_by = Column(String(100), nullable=True)
    submitted_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    __table_args__ = (
        Index("idx_vendor_submitted", "vendor_id", "submitted_at"),
    )

    def __repr__(self):
        return f"<SBOMRecordDB(id={self.id}, vendor_id={self.vendor_id}, format={self.format}, component_count={self.component_count})>"

    def to_dict(self):
        return {
            "id": self.id,
            "vendor_id": self.vendor_id,
            "format": self.format,
            "file_name": self.file_name,
            "component_count": self.component_count,
            "validation_status": self.validation_status,
            "validation_message": self.validation_message,
            "submitted_by": self.submitted_by,
            "submitted_at": self.submitted_at.isoformat() if self.submitted_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }