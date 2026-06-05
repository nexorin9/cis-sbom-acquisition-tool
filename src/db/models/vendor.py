from sqlalchemy import Column, Integer, String, DateTime, Text
from datetime import datetime
from ..database import Base


class VendorDB(Base):
    """Vendor database model for tracking CIS subsystem suppliers."""

    __tablename__ = "vendors"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False, unique=True, index=True)
    system_type = Column(String(50), nullable=False, index=True)
    tier = Column(String(10), nullable=False, default="C")
    contact = Column(String(255), nullable=True)
    contact_email = Column(String(255), nullable=True)
    contract_status = Column(String(20), nullable=True, default="pending")
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    def __repr__(self):
        return f"<VendorDB(id={self.id}, name={self.name}, system_type={self.system_type}, tier={self.tier})>"

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "system_type": self.system_type,
            "tier": self.tier,
            "contact": self.contact,
            "contact_email": self.contact_email,
            "contract_status": self.contract_status,
            "notes": self.notes,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }