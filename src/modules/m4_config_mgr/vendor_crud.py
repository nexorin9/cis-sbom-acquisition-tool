"""
厂商台账 CRUD 操作模块

提供厂商的创建、查询、更新、删除操作，以及审计日志记录。
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Optional, List

from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from src.db.models.vendor import VendorDB
from src.db.models.audit_log import AuditLogDB


class VendorCreateSchema:
    """厂商创建请求模型"""
    def __init__(
        self,
        name: str,
        system_type: str,
        tier: str = "C",
        contact: Optional[str] = None,
        contact_email: Optional[str] = None,
        contract_status: str = "pending",
        notes: Optional[str] = None,
    ):
        self.name = name
        self.system_type = system_type
        self.tier = tier
        self.contact = contact
        self.contact_email = contact_email
        self.contract_status = contract_status
        self.notes = notes


class VendorUpdateSchema:
    """厂商更新请求模型"""
    def __init__(
        self,
        name: Optional[str] = None,
        system_type: Optional[str] = None,
        tier: Optional[str] = None,
        contact: Optional[str] = None,
        contact_email: Optional[str] = None,
        contract_status: Optional[str] = None,
        notes: Optional[str] = None,
    ):
        self.name = name
        self.system_type = system_type
        self.tier = tier
        self.contact = contact
        self.contact_email = contact_email
        self.contract_status = contract_status
        self.notes = notes


class VendorCRUD:
    """厂商台账 CRUD 操作类"""

    # 有效的 tier 分级
    VALID_TIERS = ["A", "B", "C"]

    # 有效的合同状态
    VALID_CONTRACT_STATUSES = ["pending", "active", "expired", "terminated"]

    @staticmethod
    def _create_audit_log(
        session: Session,
        task_type: str,
        action: str,
        entity_type: str = "vendor",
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
    def create_vendor(cls, session: Session, vendor_data: VendorCreateSchema) -> VendorDB:
        """
        创建新厂商记录。

        Args:
            session: 数据库会话
            vendor_data: 厂商创建数据

        Returns:
            创建的厂商记录

        Raises:
            ValueError: 数据验证失败
            IntegrityError: 厂商名冲突
        """
        # 验证 tier
        if vendor_data.tier not in cls.VALID_TIERS:
            raise ValueError(
                f"Invalid tier '{vendor_data.tier}'. Must be one of {cls.VALID_TIERS}"
            )

        # 验证合同状态
        if vendor_data.contract_status not in cls.VALID_CONTRACT_STATUSES:
            raise ValueError(
                f"Invalid contract_status '{vendor_data.contract_status}'. "
                f"Must be one of {cls.VALID_CONTRACT_STATUSES}"
            )

        # 创建厂商记录
        vendor = VendorDB(
            name=vendor_data.name,
            system_type=vendor_data.system_type,
            tier=vendor_data.tier,
            contact=vendor_data.contact,
            contact_email=vendor_data.contact_email,
            contract_status=vendor_data.contract_status,
            notes=vendor_data.notes,
        )

        session.add(vendor)
        session.flush()  # 获取 ID

        # 记录审计日志
        cls._create_audit_log(
            session=session,
            task_type="vendor_management",
            action="create_vendor",
            entity_type="vendor",
            entity_id=str(vendor.id),
            details=f"Created vendor: {vendor.name}",
            after_state=json.dumps(vendor.to_dict(), ensure_ascii=False),
            operator="api",
        )

        session.commit()
        return vendor

    @classmethod
    def get_vendor(cls, session: Session, vendor_id: int) -> Optional[VendorDB]:
        """
        根据 ID 获取厂商记录。

        Args:
            session: 数据库会话
            vendor_id: 厂商 ID

        Returns:
            厂商记录或 None
        """
        return session.query(VendorDB).filter(VendorDB.id == vendor_id).first()

    @classmethod
    def list_vendors(
        cls, session: Session, tier: Optional[str] = None, skip: int = 0, limit: int = 100
    ) -> List[VendorDB]:
        """
        获取厂商列表，支持按 tier 过滤。

        Args:
            session: 数据库会话
            tier: 可选，按 tier 过滤
            skip: 分页偏移
            limit: 分页限制

        Returns:
            厂商记录列表
        """
        query = session.query(VendorDB)
        if tier:
            query = query.filter(VendorDB.tier == tier)
        return query.offset(skip).limit(limit).all()

    @classmethod
    def update_vendor(
        cls, session: Session, vendor_id: int, updates: VendorUpdateSchema
    ) -> Optional[VendorDB]:
        """
        更新厂商记录。

        Args:
            session: 数据库会话
            vendor_id: 厂商 ID
            updates: 更新数据

        Returns:
            更新后的厂商记录或 None

        Raises:
            ValueError: 数据验证失败
        """
        vendor = cls.get_vendor(session, vendor_id)
        if vendor is None:
            return None

        # 获取更新前的状态
        before_state = json.dumps(vendor.to_dict(), ensure_ascii=False)

        # 应用更新
        update_data = {}
        if updates.name is not None:
            update_data["name"] = updates.name
        if updates.system_type is not None:
            update_data["system_type"] = updates.system_type
        if updates.tier is not None:
            if updates.tier not in cls.VALID_TIERS:
                raise ValueError(f"Invalid tier '{updates.tier}'. Must be one of {cls.VALID_TIERS}")
            update_data["tier"] = updates.tier
        if updates.contact is not None:
            update_data["contact"] = updates.contact
        if updates.contact_email is not None:
            update_data["contact_email"] = updates.contact_email
        if updates.contract_status is not None:
            if updates.contract_status not in cls.VALID_CONTRACT_STATUSES:
                raise ValueError(
                    f"Invalid contract_status '{updates.contract_status}'. "
                    f"Must be one of {cls.VALID_CONTRACT_STATUSES}"
                )
            update_data["contract_status"] = updates.contract_status
        if updates.notes is not None:
            update_data["notes"] = updates.notes

        for key, value in update_data.items():
            setattr(vendor, key, value)

        # 记录审计日志
        after_state = json.dumps(vendor.to_dict(), ensure_ascii=False)
        cls._create_audit_log(
            session=session,
            task_type="vendor_management",
            action="update_vendor",
            entity_type="vendor",
            entity_id=str(vendor.id),
            details=f"Updated vendor: {vendor.name}",
            before_state=before_state,
            after_state=after_state,
            operator="api",
        )

        session.commit()
        return vendor

    @classmethod
    def delete_vendor(cls, session: Session, vendor_id: int) -> bool:
        """
        删除厂商记录。

        Args:
            session: 数据库会话
            vendor_id: 厂商 ID

        Returns:
            是否删除成功
        """
        vendor = cls.get_vendor(session, vendor_id)
        if vendor is None:
            return False

        # 记录审计日志
        before_state = json.dumps(vendor.to_dict(), ensure_ascii=False)
        cls._create_audit_log(
            session=session,
            task_type="vendor_management",
            action="delete_vendor",
            entity_type="vendor",
            entity_id=str(vendor.id),
            details=f"Deleted vendor: {vendor.name}",
            before_state=before_state,
            operator="api",
        )

        session.delete(vendor)
        session.commit()
        return True

    @classmethod
    def count_vendors(cls, session: Session, tier: Optional[str] = None) -> int:
        """
        统计厂商数量。

        Args:
            session: 数据库会话
            tier: 可选，按 tier 过滤

        Returns:
            厂商数量
        """
        query = session.query(VendorDB)
        if tier:
            query = query.filter(VendorDB.tier == tier)
        return query.count()