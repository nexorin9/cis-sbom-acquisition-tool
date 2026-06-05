"""
SBOM 记录台账 CRUD 操作模块

提供 SBOM 记录的创建、查询、列表、历史版本对比操作，以及审计日志记录。
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Optional, List

from sqlalchemy.orm import Session

from src.db.models.sbom_record import SBOMRecordDB
from src.db.models.vendor import VendorDB
from src.db.models.audit_log import AuditLogDB


class SBOMRecordCreateSchema:
    """SBOM 记录创建请求模型"""
    def __init__(
        self,
        vendor_id: int,
        format: str,
        file_name: Optional[str] = None,
        raw_content: Optional[str] = None,
        parsed_json: Optional[str] = None,
        component_count: int = 0,
        validation_status: str = "unknown",
        validation_message: Optional[str] = None,
        submitted_by: Optional[str] = None,
        submitted_at: Optional[datetime] = None,
    ):
        self.vendor_id = vendor_id
        self.format = format
        self.file_name = file_name
        self.raw_content = raw_content
        self.parsed_json = parsed_json
        self.component_count = component_count
        self.validation_status = validation_status
        self.validation_message = validation_message
        self.submitted_by = submitted_by
        self.submitted_at = submitted_at


class SBOMRecordUpdateSchema:
    """SBOM 记录更新请求模型"""
    def __init__(
        self,
        validation_status: Optional[str] = None,
        validation_message: Optional[str] = None,
        submitted_by: Optional[str] = None,
    ):
        self.validation_status = validation_status
        self.validation_message = validation_message
        self.submitted_by = submitted_by


class SBOMRecordDiffReport:
    """SBOM 版本对比报告模型"""
    def __init__(
        self,
        record_a_id: int,
        record_b_id: int,
        added_components: List[dict],
        removed_components: List[dict],
        version_changed: List[dict],
        same_components: List[dict],
    ):
        self.record_a_id = record_a_id
        self.record_b_id = record_b_id
        self.added_components = added_components
        self.removed_components = removed_components
        self.version_changed = version_changed
        self.same_components = same_components

    def to_dict(self) -> dict:
        return {
            "record_a_id": self.record_a_id,
            "record_b_id": self.record_b_id,
            "added_components": self.added_components,
            "removed_components": self.removed_components,
            "version_changed": self.version_changed,
            "same_components": self.same_components,
            "summary": {
                "added_count": len(self.added_components),
                "removed_count": len(self.removed_components),
                "version_changed_count": len(self.version_changed),
                "same_count": len(self.same_components),
            },
        }


class SBOMRecordCRUD:
    """SBOM 记录台账 CRUD 操作类"""

    # 有效的验证状态
    VALID_VALIDATION_STATUSES = ["unknown", "valid", "invalid", "partial"]

    @staticmethod
    def _create_audit_log(
        session: Session,
        task_type: str,
        action: str,
        entity_type: str = "sbom_record",
        entity_id: Optional[str] = None,
        details: Optional[str] = None,
        before_state: Optional[str] = None,
        after_state: Optional[str] = None,
        operator: str = "system",
    ) -> AuditLogDB:
        """创建审计日志记录"""
        log = AuditLogDB(
            task_type=task_type,
            operator=operator,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            details=details,
            before_state=before_state,
            after_state=after_state,
            timestamp=datetime.utcnow(),
        )
        session.add(log)
        return log

    @classmethod
    def create_record(cls, session: Session, record_data: SBOMRecordCreateSchema) -> SBOMRecordDB:
        """
        创建新 SBOM 记录。

        Args:
            session: 数据库会话
            record_data: SBOM 记录创建数据

        Returns:
            创建的 SBOM 记录

        Raises:
            ValueError: 厂商不存在或数据验证失败
        """
        # 验证厂商存在
        vendor = session.query(VendorDB).filter(VendorDB.id == record_data.vendor_id).first()
        if vendor is None:
            raise ValueError(f"Vendor with id {record_data.vendor_id} does not exist")

        # 验证状态
        if record_data.validation_status not in cls.VALID_VALIDATION_STATUSES:
            raise ValueError(
                f"Invalid validation_status '{record_data.validation_status}'. "
                f"Must be one of {cls.VALID_VALIDATION_STATUSES}"
            )

        # 创建 SBOM 记录
        record = SBOMRecordDB(
            vendor_id=record_data.vendor_id,
            format=record_data.format,
            file_name=record_data.file_name,
            raw_content=record_data.raw_content,
            parsed_json=record_data.parsed_json,
            component_count=record_data.component_count,
            validation_status=record_data.validation_status,
            validation_message=record_data.validation_message,
            submitted_by=record_data.submitted_by,
            submitted_at=record_data.submitted_at or datetime.utcnow(),
        )

        session.add(record)
        session.flush()

        # 记录审计日志
        cls._create_audit_log(
            session=session,
            task_type="sbom_record_management",
            action="create_sbom_record",
            entity_type="sbom_record",
            entity_id=str(record.id),
            details=f"Created SBOM record for vendor {record_data.vendor_id}",
            after_state=json.dumps(record.to_dict(), ensure_ascii=False),
            operator="api",
        )

        session.commit()
        return record

    @classmethod
    def get_record(cls, session: Session, record_id: int) -> Optional[SBOMRecordDB]:
        """
        根据 ID 获取 SBOM 记录。

        Args:
            session: 数据库会话
            record_id: 记录 ID

        Returns:
            SBOM 记录或 None
        """
        return session.query(SBOMRecordDB).filter(SBOMRecordDB.id == record_id).first()

    @classmethod
    def list_by_vendor(
        cls, session: Session, vendor_id: int, skip: int = 0, limit: int = 100
    ) -> List[SBOMRecordDB]:
        """
        获取指定厂商的 SBOM 记录列表。

        Args:
            session: 数据库会话
            vendor_id: 厂商 ID
            skip: 分页偏移
            limit: 分页限制

        Returns:
            SBOM 记录列表
        """
        return (
            session.query(SBOMRecordDB)
            .filter(SBOMRecordDB.vendor_id == vendor_id)
            .order_by(SBOMRecordDB.submitted_at.desc())
            .offset(skip)
            .limit(limit)
            .all()
        )

    @classmethod
    def get_latest_by_vendor(cls, session: Session, vendor_id: int) -> Optional[SBOMRecordDB]:
        """
        获取指定厂商的最新 SBOM 记录。

        Args:
            session: 数据库会话
            vendor_id: 厂商 ID

        Returns:
            最新的 SBOM 记录或 None
        """
        return (
            session.query(SBOMRecordDB)
            .filter(SBOMRecordDB.vendor_id == vendor_id)
            .order_by(SBOMRecordDB.submitted_at.desc())
            .first()
        )

    @classmethod
    def update_record(
        cls, session: Session, record_id: int, updates: SBOMRecordUpdateSchema
    ) -> Optional[SBOMRecordDB]:
        """
        更新 SBOM 记录。

        Args:
            session: 数据库会话
            record_id: 记录 ID
            updates: 更新数据

        Returns:
            更新后的记录或 None

        Raises:
            ValueError: 数据验证失败
        """
        record = cls.get_record(session, record_id)
        if record is None:
            return None

        before_state = json.dumps(record.to_dict(), ensure_ascii=False)

        update_data = {}
        if updates.validation_status is not None:
            if updates.validation_status not in cls.VALID_VALIDATION_STATUSES:
                raise ValueError(
                    f"Invalid validation_status '{updates.validation_status}'. "
                    f"Must be one of {cls.VALID_VALIDATION_STATUSES}"
                )
            update_data["validation_status"] = updates.validation_status
        if updates.validation_message is not None:
            update_data["validation_message"] = updates.validation_message
        if updates.submitted_by is not None:
            update_data["submitted_by"] = updates.submitted_by

        for key, value in update_data.items():
            setattr(record, key, value)

        after_state = json.dumps(record.to_dict(), ensure_ascii=False)
        cls._create_audit_log(
            session=session,
            task_type="sbom_record_management",
            action="update_sbom_record",
            entity_type="sbom_record",
            entity_id=str(record.id),
            details=f"Updated SBOM record {record.id}",
            before_state=before_state,
            after_state=after_state,
            operator="api",
        )

        session.commit()
        return record

    @classmethod
    def delete_record(cls, session: Session, record_id: int) -> bool:
        """
        删除 SBOM 记录。

        Args:
            session: 数据库会话
            record_id: 记录 ID

        Returns:
            是否删除成功
        """
        record = cls.get_record(session, record_id)
        if record is None:
            return False

        before_state = json.dumps(record.to_dict(), ensure_ascii=False)
        cls._create_audit_log(
            session=session,
            task_type="sbom_record_management",
            action="delete_sbom_record",
            entity_type="sbom_record",
            entity_id=str(record.id),
            details=f"Deleted SBOM record {record.id}",
            before_state=before_state,
            operator="api",
        )

        session.delete(record)
        session.commit()
        return True

    @classmethod
    def count_by_vendor(cls, session: Session, vendor_id: int) -> int:
        """
        统计指定厂商的 SBOM 记录数量。

        Args:
            session: 数据库会话
            vendor_id: 厂商 ID

        Returns:
            记录数量
        """
        return session.query(SBOMRecordDB).filter(SBOMRecordDB.vendor_id == vendor_id).count()

    @classmethod
    def compare_sbom_versions(
        cls, session: Session, record_id_a: int, record_id_b: int
    ) -> Optional[SBOMRecordDiffReport]:
        """
        对比两个 SBOM版本的差异。

        Args:
            session: 数据库会话
            record_id_a: 记录 A 的 ID
            record_id_b: 记录 B 的 ID

        Returns:
            版本对比报告或 None（当某个记录不存在时）
        """
        record_a = cls.get_record(session, record_id_a)
        record_b = cls.get_record(session, record_id_b)

        if record_a is None or record_b is None:
            return None

        # 解析 JSON 内容
        def parse_components(parsed_json_str: Optional[str]) -> List[dict]:
            if not parsed_json_str:
                return []
            try:
                data = json.loads(parsed_json_str)
                if isinstance(data, dict):
                    return data.get("components", [])
                elif isinstance(data, list):
                    return data
                return []
            except (json.JSONDecodeError, TypeError):
                return []

        components_a = parse_components(record_a.parsed_json)
        components_b = parse_components(record_b.parsed_json)

        # 构建 name -> component索引（按 name 分组，保留所有版本）
        def build_name_index(components: List[dict]) -> dict:
            idx = {}
            for comp in components:
                name = comp.get("name", "")
                if name not in idx:
                    idx[name] = []
                idx[name].append(comp)
            return idx

        idx_a = build_name_index(components_a)
        idx_b = build_name_index(components_b)

        names_a = set(idx_a.keys())
        names_b = set(idx_b.keys())

        # 只在 A 不在 B：被移除的组件（取 A 中的版本信息）
        removed = []
        for name in names_a - names_b:
            for comp in idx_a[name]:
                removed.append({
                    "name": name,
                    "version": comp.get("version"),
                    "component": comp,
                })

        # 只在 B 不在 A：新增的组件（取 B 中的版本信息）
        added = []
        for name in names_b - names_a:
            for comp in idx_b[name]:
                added.append({
                    "name": name,
                    "version": comp.get("version"),
                    "component": comp,
                })

        # 在 A 和 B 中都存在：需要比较版本
        version_changed = []
        same = []
        for name in names_a & names_b:
            comps_a = idx_a[name]
            comps_b = idx_b[name]

            # 收集所有版本
            versions_a = {c.get("version", "") for c in comps_a}
            versions_b = {c.get("version", "") for c in comps_b}

            if versions_a == versions_b:
                # 版本完全相同，取第一条作为代表
                same.append({
                    "name": name,
                    "version": comps_a[0].get("version"),
                    "component": comps_a[0],
                })
            else:
                # 版本不同，记录变化
                version_changed.append({
                    "name": name,
                    "versions_a": list(versions_a),
                    "versions_b": list(versions_b),
                    "component_a": comps_a[0] if comps_a else None,
                    "component_b": comps_b[0] if comps_b else None,
                })

        return SBOMRecordDiffReport(
            record_a_id=record_id_a,
            record_b_id=record_id_b,
            added_components=added,
            removed_components=removed,
            version_changed=version_changed,
            same_components=same,
        )