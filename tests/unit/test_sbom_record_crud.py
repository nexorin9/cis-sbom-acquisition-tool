"""
单元测试：SBOM 记录台账 CRUD
"""

import json
import pytest
from datetime import datetime

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.db.database import Base
from src.db.models.vendor import VendorDB
from src.db.models.sbom_record import SBOMRecordDB
from src.db.models.audit_log import AuditLogDB
from src.modules.m4_config_mgr.sbom_record_crud import (
    SBOMRecordCRUD,
    SBOMRecordCreateSchema,
    SBOMRecordUpdateSchema,
)


@pytest.fixture
def db_session():
    """创建内存 SQLite 数据库会话"""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    session = SessionLocal()

    # 创建测试厂商
    vendor = VendorDB(
        id=1,
        name="测试厂商",
        system_type="his",
        tier="A",
        contact="张三",
        contact_email="test@example.com",
        contract_status="active",
    )
    session.add(vendor)
    vendor2 = VendorDB(
        id=2,
        name="测试厂商B",
        system_type="emr",
        tier="B",
        contact="李四",
        contact_email="test2@example.com",
        contract_status="pending",
    )
    session.add(vendor2)
    session.commit()

    yield session

    session.close()


class TestSBOMRecordCreate:
    """测试创建 SBOM 记录"""

    def test_create_record_basic(self, db_session):
        """测试基本创建"""
        record_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            file_name="test_sbom.json",
            component_count=5,
            validation_status="valid",
            submitted_by="admin",
        )
        record = SBOMRecordCRUD.create_record(db_session, record_data)

        assert record.id is not None
        assert record.vendor_id == 1
        assert record.format == "cyclonedx"
        assert record.file_name == "test_sbom.json"
        assert record.component_count == 5
        assert record.validation_status == "valid"
        assert record.submitted_by == "admin"

    def test_create_record_with_parsed_json(self, db_session):
        """测试带 parsed_json 的创建"""
        parsed_json = json.dumps({
            "components": [
                {"name": "component-a", "version": "1.0.0"},
                {"name": "component-b", "version": "2.0.0"},
            ]
        })
        record_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            parsed_json=parsed_json,
            component_count=2,
        )
        record = SBOMRecordCRUD.create_record(db_session, record_data)

        assert record.component_count == 2
        assert record.parsed_json == parsed_json

    def test_create_record_vendor_not_found(self, db_session):
        """测试厂商不存在时创建失败"""
        record_data = SBOMRecordCreateSchema(
            vendor_id=999,
            format="cyclonedx",
        )
        with pytest.raises(ValueError, match="does not exist"):
            SBOMRecordCRUD.create_record(db_session, record_data)

    def test_create_record_invalid_validation_status(self, db_session):
        """测试无效验证状态"""
        record_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            validation_status="invalid_status",
        )
        with pytest.raises(ValueError, match="Invalid validation_status"):
            SBOMRecordCRUD.create_record(db_session, record_data)

    def test_create_record_creates_audit_log(self, db_session):
        """测试创建时写入审计日志"""
        record_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="spdx",
            submitted_by="tester",
        )
        record = SBOMRecordCRUD.create_record(db_session, record_data)

        # 检查审计日志
        audit_logs = db_session.query(AuditLogDB).filter(
            AuditLogDB.entity_type == "sbom_record",
            AuditLogDB.entity_id == str(record.id),
        ).all()
        assert len(audit_logs) == 1
        assert audit_logs[0].action == "create_sbom_record"


class TestSBOMRecordGet:
    """测试获取 SBOM 记录"""

    def test_get_record_exists(self, db_session):
        """测试获取存在的记录"""
        record_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            component_count=3,
        )
        created = SBOMRecordCRUD.create_record(db_session, record_data)

        record = SBOMRecordCRUD.get_record(db_session, created.id)
        assert record is not None
        assert record.id == created.id

    def test_get_record_not_exists(self, db_session):
        """测试获取不存在的记录"""
        record = SBOMRecordCRUD.get_record(db_session, 9999)
        assert record is None


class TestSBOMRecordList:
    """测试列表查询"""

    def test_list_by_vendor(self, db_session):
        """测试按厂商列表"""
        # 创建多条记录
        for i in range(3):
            record_data = SBOMRecordCreateSchema(
                vendor_id=1,
                format="cyclonedx",
                component_count=i + 1,
            )
            SBOMRecordCRUD.create_record(db_session, record_data)

        records = SBOMRecordCRUD.list_by_vendor(db_session,1)
        assert len(records) == 3

    def test_list_by_vendor_empty(self, db_session):
        """测试无记录时返回空列表"""
        records = SBOMRecordCRUD.list_by_vendor(db_session, 999)
        assert len(records) == 0

    def test_list_by_vendor_pagination(self, db_session):
        """测试分页"""
        for i in range(5):
            record_data = SBOMRecordCreateSchema(
                vendor_id=1,
                format="cyclonedx",
            )
            SBOMRecordCRUD.create_record(db_session, record_data)

        records = SBOMRecordCRUD.list_by_vendor(db_session, 1, skip=2, limit=2)
        assert len(records) == 2

    def test_get_latest_by_vendor(self, db_session):
        """测试获取最新记录"""
        # 创建多条记录（时间不同）
        for i in range(3):
            record_data = SBOMRecordCreateSchema(
                vendor_id=1,
                format="cyclonedx",
                component_count=i + 1,
            )
            SBOMRecordCRUD.create_record(db_session, record_data)

        latest = SBOMRecordCRUD.get_latest_by_vendor(db_session, 1)
        assert latest is not None
        # 最新记录应该是最后创建的
        all_records = SBOMRecordCRUD.list_by_vendor(db_session, 1)
        assert latest.id == all_records[0].id

    def test_count_by_vendor(self, db_session):
        """测试统计数量"""
        for i in range(4):
            record_data = SBOMRecordCreateSchema(
                vendor_id=1,
                format="cyclonedx",
            )
            SBOMRecordCRUD.create_record(db_session, record_data)

        count = SBOMRecordCRUD.count_by_vendor(db_session, 1)
        assert count == 4


class TestSBOMRecordUpdate:
    """测试更新 SBOM 记录"""

    def test_update_validation_status(self, db_session):
        """测试更新验证状态"""
        record_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            validation_status="unknown",
        )
        record = SBOMRecordCRUD.create_record(db_session, record_data)

        update_data = SBOMRecordUpdateSchema(validation_status="valid")
        updated = SBOMRecordCRUD.update_record(db_session, record.id, update_data)

        assert updated is not None
        assert updated.validation_status == "valid"

    def test_update_creates_audit_log(self, db_session):
        """测试更新时写入审计日志"""
        record_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
        )
        record = SBOMRecordCRUD.create_record(db_session, record_data)

        update_data = SBOMRecordUpdateSchema(validation_status="valid")
        SBOMRecordCRUD.update_record(db_session, record.id, update_data)

        audit_logs = db_session.query(AuditLogDB).filter(
            AuditLogDB.entity_type == "sbom_record",
            AuditLogDB.entity_id == str(record.id),
            AuditLogDB.action == "update_sbom_record",
        ).all()
        assert len(audit_logs) == 1

    def test_update_nonexistent_record(self, db_session):
        """测试更新不存在的记录"""
        update_data = SBOMRecordUpdateSchema(validation_status="valid")
        updated = SBOMRecordCRUD.update_record(db_session, 9999, update_data)
        assert updated is None

    def test_update_invalid_status(self, db_session):
        """测试更新为无效状态"""
        record_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
        )
        record = SBOMRecordCRUD.create_record(db_session, record_data)

        update_data = SBOMRecordUpdateSchema(validation_status="bad_status")
        with pytest.raises(ValueError, match="Invalid validation_status"):
            SBOMRecordCRUD.update_record(db_session, record.id, update_data)


class TestSBOMRecordDelete:
    """测试删除 SBOM 记录"""

    def test_delete_record(self, db_session):
        """测试删除记录"""
        record_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
        )
        record = SBOMRecordCRUD.create_record(db_session, record_data)
        record_id = record.id

        deleted = SBOMRecordCRUD.delete_record(db_session, record_id)
        assert deleted is True

        # 验证已删除
        assert SBOMRecordCRUD.get_record(db_session, record_id) is None

    def test_delete_creates_audit_log(self, db_session):
        """测试删除时写入审计日志"""
        record_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
        )
        record = SBOMRecordCRUD.create_record(db_session, record_data)

        SBOMRecordCRUD.delete_record(db_session, record.id)

        audit_logs = db_session.query(AuditLogDB).filter(
            AuditLogDB.entity_type == "sbom_record",
            AuditLogDB.entity_id == str(record.id),
            AuditLogDB.action == "delete_sbom_record",
        ).all()
        assert len(audit_logs) == 1

    def test_delete_nonexistent_record(self, db_session):
        """测试删除不存在的记录"""
        deleted = SBOMRecordCRUD.delete_record(db_session, 9999)
        assert deleted is False


class TestSBOMVersionDiff:
    """测试 SBOM 版本对比"""

    def test_compare_versions_all_new(self, db_session):
        """测试对比：A 无组件，B 有组件"""
        record_a_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            parsed_json=json.dumps({"components": []}),
            component_count=0,
        )
        record_a = SBOMRecordCRUD.create_record(db_session, record_a_data)

        record_b_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            parsed_json=json.dumps({
                "components": [
                    {"name": "component-a", "version": "1.0.0"},
                    {"name": "component-b", "version": "2.0.0"},
                ]
            }),
            component_count=2,
        )
        record_b = SBOMRecordCRUD.create_record(db_session, record_b_data)

        diff = SBOMRecordCRUD.compare_sbom_versions(db_session, record_a.id, record_b.id)

        assert diff is not None
        assert len(diff.added_components) == 2
        assert len(diff.removed_components) == 0
        assert len(diff.version_changed) == 0
        assert len(diff.same_components) == 0

    def test_compare_versions_all_removed(self, db_session):
        """测试对比：A 有组件，B 无组件"""
        record_a_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            parsed_json=json.dumps({
                "components": [
                    {"name": "component-a", "version": "1.0.0"},
                ]
            }),
            component_count=1,
        )
        record_a = SBOMRecordCRUD.create_record(db_session, record_a_data)

        record_b_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            parsed_json=json.dumps({"components": []}),
            component_count=0,
        )
        record_b = SBOMRecordCRUD.create_record(db_session, record_b_data)

        diff = SBOMRecordCRUD.compare_sbom_versions(db_session, record_a.id, record_b.id)

        assert diff is not None
        assert len(diff.added_components) == 0
        assert len(diff.removed_components) == 1
        assert len(diff.version_changed) == 0

    def test_compare_versions_version_changed(self, db_session):
        """测试对比：同名但版本不同"""
        record_a_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            parsed_json=json.dumps({
                "components": [
                    {"name": "component-a", "version": "1.0.0"},
                ]
            }),
            component_count=1,
        )
        record_a = SBOMRecordCRUD.create_record(db_session, record_a_data)

        record_b_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            parsed_json=json.dumps({
                "components": [
                    {"name": "component-a", "version": "2.0.0"},
                ]
            }),
            component_count=1,
        )
        record_b = SBOMRecordCRUD.create_record(db_session, record_b_data)

        diff = SBOMRecordCRUD.compare_sbom_versions(db_session, record_a.id, record_b.id)

        assert diff is not None
        assert len(diff.added_components) == 0
        assert len(diff.removed_components) == 0
        assert len(diff.version_changed) == 1
        assert diff.version_changed[0]["name"] == "component-a"
        assert diff.version_changed[0]["versions_a"] == ["1.0.0"]
        assert diff.version_changed[0]["versions_b"] == ["2.0.0"]

    def test_compare_versions_same(self, db_session):
        """测试对比：完全相同"""
        parsed_json = json.dumps({
            "components": [
                {"name": "component-a", "version": "1.0.0"},
            ]
        })
        record_a_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            parsed_json=parsed_json,
            component_count=1,
        )
        record_a = SBOMRecordCRUD.create_record(db_session, record_a_data)

        record_b_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            parsed_json=parsed_json,
            component_count=1,
        )
        record_b = SBOMRecordCRUD.create_record(db_session, record_b_data)

        diff = SBOMRecordCRUD.compare_sbom_versions(db_session, record_a.id, record_b.id)

        assert diff is not None
        assert len(diff.added_components) == 0
        assert len(diff.removed_components) == 0
        assert len(diff.version_changed) == 0
        assert len(diff.same_components) == 1

    def test_compare_versions_nonexistent_record(self, db_session):
        """测试对比：不存在的记录"""
        record_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
        )
        record = SBOMRecordCRUD.create_record(db_session, record_data)

        diff = SBOMRecordCRUD.compare_sbom_versions(db_session, record.id, 9999)
        assert diff is None

    def test_compare_versions_diff_report_to_dict(self, db_session):
        """测试对比报告序列化"""
        record_a_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            parsed_json=json.dumps({
                "components": [
                    {"name": "component-a", "version": "1.0.0"},
                    {"name": "component-b", "version": "1.0.0"},
                ]
            }),
        )
        record_a = SBOMRecordCRUD.create_record(db_session, record_a_data)

        record_b_data = SBOMRecordCreateSchema(
            vendor_id=1,
            format="cyclonedx",
            parsed_json=json.dumps({
                "components": [
                    {"name": "component-b", "version": "2.0.0"},
                    {"name": "component-c", "version": "1.0.0"},
                ]
            }),
        )
        record_b = SBOMRecordCRUD.create_record(db_session, record_b_data)

        diff = SBOMRecordCRUD.compare_sbom_versions(db_session, record_a.id, record_b.id)
        diff_dict = diff.to_dict()

        assert "record_a_id" in diff_dict
        assert "record_b_id" in diff_dict
        assert "added_components" in diff_dict
        assert "removed_components" in diff_dict
        assert "version_changed" in diff_dict
        assert "same_components" in diff_dict
        assert "summary" in diff_dict
        # component-a 只在 A 中：removed
        assert diff_dict["summary"]["removed_count"] == 1
        # component-c 只在 B 中：added
        assert diff_dict["summary"]["added_count"] == 1
        # component-b 在 A 和 B 中都有，但版本不同：version_changed
        assert diff_dict["summary"]["version_changed_count"] == 1