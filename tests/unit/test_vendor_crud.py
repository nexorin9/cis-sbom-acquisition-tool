"""Unit tests for vendor CRUD operations."""

import pytest

from src.db.database import get_engine, get_session_maker, init_database, drop_all_tables
from src.db.models import VendorDB, AuditLogDB
from src.modules.m4_config_mgr.vendor_crud import VendorCRUD, VendorCreateSchema, VendorUpdateSchema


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


class TestVendorCRUDCreate:
    """Test vendor creation."""

    def test_create_vendor_basic(self, session):
        """Test creating a basic vendor."""
        vendor_data = VendorCreateSchema(
            name="测试HIS厂商",
            system_type="HIS",
            tier="A",
            contact="张三",
            contact_email="zhangsan@example.com",
        )
        vendor = VendorCRUD.create_vendor(session, vendor_data)

        assert vendor.id is not None
        assert vendor.name == "测试HIS厂商"
        assert vendor.system_type == "HIS"
        assert vendor.tier == "A"
        assert vendor.contact == "张三"
        assert vendor.contact_email == "zhangsan@example.com"
        assert vendor.contract_status == "pending"

    def test_create_vendor_default_tier(self, session):
        """Test creating a vendor with default tier."""
        vendor_data = VendorCreateSchema(
            name="测试厂商",
            system_type="EMR",
        )
        vendor = VendorCRUD.create_vendor(session, vendor_data)

        assert vendor.tier == "C"

    def test_create_vendor_invalid_tier(self, session):
        """Test creating a vendor with invalid tier raises error."""
        vendor_data = VendorCreateSchema(
            name="测试厂商",
            system_type="HIS",
            tier="D",  # Invalid tier
        )
        with pytest.raises(ValueError, match="Invalid tier"):
            VendorCRUD.create_vendor(session, vendor_data)

    def test_create_vendor_invalid_contract_status(self, session):
        """Test creating a vendor with invalid contract_status raises error."""
        vendor_data = VendorCreateSchema(
            name="测试厂商",
            system_type="HIS",
            contract_status="invalid_status",
        )
        with pytest.raises(ValueError, match="Invalid contract_status"):
            VendorCRUD.create_vendor(session, vendor_data)

    def test_create_vendor_creates_audit_log(self, session):
        """Test that creating a vendor creates an audit log entry."""
        vendor_data = VendorCreateSchema(
            name="审计测试厂商",
            system_type="手麻",
            tier="B",
        )
        vendor = VendorCRUD.create_vendor(session, vendor_data)

        # Check audit log was created
        logs = session.query(AuditLogDB).filter(
            AuditLogDB.action == "create_vendor",
            AuditLogDB.entity_type == "vendor",
            AuditLogDB.entity_id == str(vendor.id),
        ).all()
        assert len(logs) == 1
        assert logs[0].task_type == "vendor_management"


class TestVendorCRUDRead:
    """Test vendor retrieval."""

    def test_get_vendor_by_id(self, session):
        """Test getting a vendor by ID."""
        vendor_data = VendorCreateSchema(name="查询测试厂商", system_type="ICU", tier="A")
        created = VendorCRUD.create_vendor(session, vendor_data)

        retrieved = VendorCRUD.get_vendor(session, created.id)
        assert retrieved is not None
        assert retrieved.id == created.id
        assert retrieved.name == "查询测试厂商"

    def test_get_vendor_not_found(self, session):
        """Test getting a non-existent vendor returns None."""
        result = VendorCRUD.get_vendor(session, 9999)
        assert result is None

    def test_list_vendors(self, session):
        """Test listing all vendors."""
        VendorCRUD.create_vendor(session, VendorCreateSchema(name="厂商A", system_type="HIS", tier="A"))
        VendorCRUD.create_vendor(session, VendorCreateSchema(name="厂商B", system_type="EMR", tier="B"))
        VendorCRUD.create_vendor(session, VendorCreateSchema(name="厂商C", system_type="手麻", tier="C"))

        vendors = VendorCRUD.list_vendors(session)
        assert len(vendors) == 3

    def test_list_vendors_filter_by_tier(self, session):
        """Test listing vendors filtered by tier."""
        VendorCRUD.create_vendor(session, VendorCreateSchema(name="A级厂商", system_type="HIS", tier="A"))
        VendorCRUD.create_vendor(session, VendorCreateSchema(name="A级厂商2", system_type="EMR", tier="A"))
        VendorCRUD.create_vendor(session, VendorCreateSchema(name="B级厂商", system_type="手麻", tier="B"))

        vendors = VendorCRUD.list_vendors(session, tier="A")
        assert len(vendors) == 2
        for v in vendors:
            assert v.tier == "A"

    def test_list_vendors_pagination(self, session):
        """Test listing vendors with pagination."""
        for i in range(5):
            VendorCRUD.create_vendor(session, VendorCreateSchema(
                name=f"分页厂商{i}", system_type="HIS", tier="C"
            ))

        vendors = VendorCRUD.list_vendors(session, skip=2, limit=2)
        assert len(vendors) == 2

    def test_count_vendors(self, session):
        """Test counting vendors."""
        VendorCRUD.create_vendor(session, VendorCreateSchema(name="计数厂商1", system_type="HIS", tier="A"))
        VendorCRUD.create_vendor(session, VendorCreateSchema(name="计数厂商2", system_type="EMR", tier="A"))
        VendorCRUD.create_vendor(session, VendorCreateSchema(name="计数厂商3", system_type="手麻", tier="B"))

        assert VendorCRUD.count_vendors(session) == 3
        assert VendorCRUD.count_vendors(session, tier="A") == 2
        assert VendorCRUD.count_vendors(session, tier="B") == 1


class TestVendorCRUDUpdate:
    """Test vendor updates."""

    def test_update_vendor_basic(self, session):
        """Test updating vendor basic fields."""
        vendor_data = VendorCreateSchema(name="更新前厂商", system_type="HIS", tier="C")
        vendor = VendorCRUD.create_vendor(session, vendor_data)

        update_data = VendorUpdateSchema(
            name="更新后厂商",
            tier="A",
            contact="李四",
        )
        updated = VendorCRUD.update_vendor(session, vendor.id, update_data)

        assert updated is not None
        assert updated.name == "更新后厂商"
        assert updated.tier == "A"
        assert updated.contact == "李四"
        assert updated.system_type == "HIS"  # Unchanged

    def test_update_vendor_partial(self, session):
        """Test partial update of vendor."""
        vendor_data = VendorCreateSchema(
            name="部分更新厂商",
            system_type="EMR",
            tier="B",
            contact="王五",
        )
        vendor = VendorCRUD.create_vendor(session, vendor_data)

        update_data = VendorUpdateSchema(tier="A")
        updated = VendorCRUD.update_vendor(session, vendor.id, update_data)

        assert updated.tier == "A"
        assert updated.contact == "王五"  # Unchanged

    def test_update_vendor_invalid_tier(self, session):
        """Test updating vendor with invalid tier raises error."""
        vendor_data = VendorCreateSchema(name="验证失败厂商", system_type="HIS", tier="C")
        vendor = VendorCRUD.create_vendor(session, vendor_data)

        update_data = VendorUpdateSchema(tier="D")
        with pytest.raises(ValueError, match="Invalid tier"):
            VendorCRUD.update_vendor(session, vendor.id, update_data)

    def test_update_vendor_not_found(self, session):
        """Test updating non-existent vendor returns None."""
        update_data = VendorUpdateSchema(name="不存在的厂商")
        result = VendorCRUD.update_vendor(session, 9999, update_data)
        assert result is None

    def test_update_vendor_creates_audit_log(self, session):
        """Test that updating a vendor creates audit log entries."""
        vendor_data = VendorCreateSchema(name="审计更新厂商", system_type="手麻", tier="B")
        vendor = VendorCRUD.create_vendor(session, vendor_data)

        update_data = VendorUpdateSchema(tier="A")
        VendorCRUD.update_vendor(session, vendor.id, update_data)

        logs = session.query(AuditLogDB).filter(
            AuditLogDB.action == "update_vendor",
            AuditLogDB.entity_type == "vendor",
            AuditLogDB.entity_id == str(vendor.id),
        ).all()
        assert len(logs) == 1
        assert logs[0].before_state is not None
        assert logs[0].after_state is not None


class TestVendorCRUDDelete:
    """Test vendor deletion."""

    def test_delete_vendor_basic(self, session):
        """Test deleting a vendor."""
        vendor_data = VendorCreateSchema(name="删除测试厂商", system_type="ICU", tier="A")
        vendor = VendorCRUD.create_vendor(session, vendor_data)
        vendor_id = vendor.id

        result = VendorCRUD.delete_vendor(session, vendor_id)
        assert result is True

        # Verify vendor is deleted
        assert VendorCRUD.get_vendor(session, vendor_id) is None

    def test_delete_vendor_not_found(self, session):
        """Test deleting non-existent vendor returns False."""
        result = VendorCRUD.delete_vendor(session, 9999)
        assert result is False

    def test_delete_vendor_creates_audit_log(self, session):
        """Test that deleting a vendor creates audit log entry."""
        vendor_data = VendorCreateSchema(name="审计删除厂商", system_type="输血", tier="B")
        vendor = VendorCRUD.create_vendor(session, vendor_data)
        vendor_id = vendor.id

        VendorCRUD.delete_vendor(session, vendor_id)

        logs = session.query(AuditLogDB).filter(
            AuditLogDB.action == "delete_vendor",
            AuditLogDB.entity_type == "vendor",
            AuditLogDB.entity_id == str(vendor_id),
        ).all()
        assert len(logs) == 1
        assert logs[0].before_state is not None


class TestVendorTierWeight:
    """Test vendor tier validation."""

    def test_valid_tiers(self, session):
        """Test all valid tier values."""
        for tier in ["A", "B", "C"]:
            vendor_data = VendorCreateSchema(
                name=f"测试{tier}级",
                system_type="HIS",
                tier=tier,
            )
            vendor = VendorCRUD.create_vendor(session, vendor_data)
            assert vendor.tier == tier


if __name__ == "__main__":
    pytest.main([__file__, "-v"])