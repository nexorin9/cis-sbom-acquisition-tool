from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey, Index, Float
from datetime import datetime
from ..database import Base


class VulnMatchDB(Base):
    """Vulnerability match database model for storing SBOM-vulnerability matching results."""

    __tablename__ = "vuln_matches"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sbom_record_id = Column(Integer, ForeignKey("sbom_records.id", ondelete="CASCADE"), nullable=False, index=True)
    cve_id = Column(String(50), nullable=False, index=True)
    component_name = Column(String(255), nullable=False, index=True)
    component_version = Column(String(100), nullable=False)
    cvss_score = Column(Float, nullable=True)
    severity = Column(String(20), nullable=True, index=True)
    business_impact_weight = Column(Float, default=1.0)
    risk_score = Column(Float, nullable=True)
    status = Column(String(20), default="open", index=True)
    matched_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    __table_args__ = (
        Index("idx_sbom_cve", "sbom_record_id", "cve_id"),
        Index("idx_component_severity", "component_name", "severity"),
    )

    def __repr__(self):
        return f"<VulnMatchDB(id={self.id}, cve_id={self.cve_id}, component={self.component_name}:{self.component_version}, risk_score={self.risk_score})>"

    def to_dict(self):
        return {
            "id": self.id,
            "sbom_record_id": self.sbom_record_id,
            "cve_id": self.cve_id,
            "component_name": self.component_name,
            "component_version": self.component_version,
            "cvss_score": self.cvss_score,
            "severity": self.severity,
            "business_impact_weight": self.business_impact_weight,
            "risk_score": self.risk_score,
            "status": self.status,
            "matched_at": self.matched_at.isoformat() if self.matched_at else None,
            "notes": self.notes,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }