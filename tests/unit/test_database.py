"""Unit tests for database initialization and models."""

import pytest
from datetime import datetime

from src.db.database import (
    Base, get_engine, init_database, drop_all_tables,
    get_session_maker, get_db_session
)
from src.db.models import VendorDB, SBOMRecordDB, VulnMatchDB, AuditLogDB


@pytest.fixture
def in_memory_engine():
    """Create an in-memory SQLite engine for testing."""
    engine = get_engine("sqlite:///:memory:")
    init_database(engine)
    yield engine
    drop_all_tables(engine)


@pytest.fixture
def session(in_memory_engine):
    """Create a database session for testing."""
    SessionLocal = get_session_maker(in_memory_engine)
    session = SessionLocal()
    yield session
    session.close()


class TestDatabaseInitialization:
    """Test database initialization."""

    def test_tables_created(self, in_memory_engine):
        """Verify all tables are created successfully."""
        from sqlalchemy import inspect

        inspector = inspect(in_memory_engine)
        table_names = inspector.get_table_names()

        expected_tables = ["vendors", "sbom_records", "vuln_matches", "audit_logs"]
        for table in expected_tables:
            assert table in table_names, f"Table {table} not found"

    def test_all_models_mapped(self, in_memory_engine):
        """Verify all models are properly mapped."""
        from sqlalchemy import inspect

        inspector = inspect(in_memory_engine)
        columns = inspector.get_columns("vendors")
        column_names = [col["name"] for col in columns]
        assert "name" in column_names
        assert "system_type" in column_names
        assert "tier" in column_names

        columns = inspector.get_columns("sbom_records")
        column_names = [col["name"] for col in columns]
        assert "vendor_id" in column_names
        assert "format" in column_names

        columns = inspector.get_columns("vuln_matches")
        column_names = [col["name"] for col in columns]
        assert "cve_id" in column_names
        assert "component_name" in column_names

        columns = inspector.get_columns("audit_logs")
        column_names = [col["name"] for col in columns]
        assert "task_type" in column_names
        assert "action" in column_names


class TestVendorModel:
    """Test VendorDB model."""

    def test_create_vendor(self, session):
        """Test creating a vendor."""
        vendor = VendorDB(
            name="测试HIS厂商",
            system_type="HIS",
            tier="A",
            contact="张三",
            contact_email="zhangsan@example.com",
            contract_status="active"
        )
        session.add(vendor)
        session.commit()

        assert vendor.id is not None
        assert vendor.name == "测试HIS厂商"
        assert vendor.system_type == "HIS"
        assert vendor.tier == "A"
        assert vendor.created_at is not None

    def test_vendor_to_dict(self, session):
        """Test vendor to_dict method."""
        vendor = VendorDB(
            name="测试厂商2",
            system_type="EMR",
            tier="B"
        )
        session.add(vendor)
        session.commit()

        d = vendor.to_dict()
        assert d["name"] == "测试厂商2"
        assert d["system_type"] == "EMR"
        assert d["tier"] == "B"
        assert "created_at" in d


class TestSBOMRecordModel:
    """Test SBOMRecordDB model."""

    def test_create_sbom_record(self, session):
        """Test creating an SBOM record."""
        vendor = VendorDB(name="测试厂商SBOM", system_type="手麻", tier="A")
        session.add(vendor)
        session.commit()

        sbom = SBOMRecordDB(
            vendor_id=vendor.id,
            format="CycloneDX",
            file_name="test_sbom.json",
            component_count=10,
            validation_status="pass",
            submitted_by="系统管理员"
        )
        session.add(sbom)
        session.commit()

        assert sbom.id is not None
        assert sbom.vendor_id == vendor.id
        assert sbom.format == "CycloneDX"
        assert sbom.component_count == 10


class TestVulnMatchModel:
    """Test VulnMatchDB model."""

    def test_create_vuln_match(self, session):
        """Test creating a vulnerability match."""
        vendor = VendorDB(name="测试厂商VM", system_type="ICU", tier="A")
        session.add(vendor)
        session.commit()

        sbom = SBOMRecordDB(
            vendor_id=vendor.id,
            format="SPDX",
            component_count=5
        )
        session.add(sbom)
        session.commit()

        vuln = VulnMatchDB(
            sbom_record_id=sbom.id,
            cve_id="CVE-2021-44228",
            component_name="log4j",
            component_version="2.14.0",
            cvss_score=10.0,
            severity="Critical",
            risk_score=10.0,
            status="open"
        )
        session.add(vuln)
        session.commit()

        assert vuln.id is not None
        assert vuln.cve_id == "CVE-2021-44228"
        assert vuln.component_name == "log4j"


class TestAuditLogModel:
    """Test AuditLogDB model."""

    def test_create_audit_log(self, session):
        """Test creating an audit log entry."""
        log = AuditLogDB(
            task_type="vendor",
            operator="admin",
            action="create",
            entity_type="vendor",
            entity_id="1",
            details="Created new vendor",
            ip_address="127.0.0.1"
        )
        session.add(log)
        session.commit()

        assert log.id is not None
        assert log.task_type == "vendor"
        assert log.action == "create"
        assert log.timestamp is not None


class TestModelRelationships:
    """Test model relationships and foreign keys."""

    def test_vendor_sbom_relationship(self, session):
        """Test vendor has many SBOM records."""
        vendor = VendorDB(name="关系测试厂商", system_type="输血", tier="A")
        session.add(vendor)
        session.commit()

        sbom1 = SBOMRecordDB(vendor_id=vendor.id, format="CycloneDX", component_count=3)
        sbom2 = SBOMRecordDB(vendor_id=vendor.id, format="SPDX", component_count=5)
        session.add_all([sbom1, sbom2])
        session.commit()

        assert sbom1.vendor_id == vendor.id
        assert sbom2.vendor_id == vendor.id
        assert vendor.id is not None

    def test_sbom_vuln_relationship(self, session):
        """Test SBOM record has many vulnerability matches."""
        vendor = VendorDB(name="漏洞关系厂商", system_type="手麻", tier="A")
        session.add(vendor)
        session.commit()

        sbom = SBOMRecordDB(vendor_id=vendor.id, format="Excel", component_count=8)
        session.add(sbom)
        session.commit()

        vuln1 = VulnMatchDB(sbom_record_id=sbom.id, cve_id="CVE-2021-44228", component_name="log4j", component_version="2.0.0")
        vuln2 = VulnMatchDB(sbom_record_id=sbom.id, cve_id="CVE-2022-22965", component_name="spring-core", component_version="5.3.18")
        session.add_all([vuln1, vuln2])
        session.commit()

        assert vuln1.sbom_record_id == sbom.id
        assert vuln2.sbom_record_id == sbom.id


if __name__ == "__main__":
    pytest.main([__file__, "-v"])