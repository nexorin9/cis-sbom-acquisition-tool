"""
FastAPI 路由：厂商台账 CRUD API

提供厂商的创建、查询、更新、删除操作。
"""

from __future__ import annotations

from typing import Optional, List

from fastapi import APIRouter, HTTPException, Depends, Query
from pydantic import BaseModel, Field

from src.db.database import get_engine, get_session
from src.modules.m4_config_mgr.vendor_crud import VendorCRUD, VendorCreateSchema, VendorUpdateSchema


router = APIRouter(prefix="/api/v1/vendors", tags=["厂商台账"])


def get_db():
    """获取数据库会话的依赖项"""
    engine = get_engine()
    SessionLocal = get_session(engine)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 请求/响应模型
# ---------------------------------------------------------------------------

class VendorRequest(BaseModel):
    """厂商创建/更新请求模型"""
    name: str = Field(..., min_length=1, max_length=255, description="厂商名称")
    system_type: str = Field(..., min_length=1, max_length=50, description="系统类型：his/emr/手麻/icu/输血等")
    tier: str = Field(default="C", description="厂商分级：A级（大型HIS）/B级（专科系统）/C级（小厂商/停更系统）")
    contact: Optional[str] = Field(default=None, max_length=255, description="联系人")
    contact_email: Optional[str] = Field(default=None, max_length=255, description="联系邮箱")
    contract_status: str = Field(default="pending", description="合同状态：pending/active/expired/terminated")
    notes: Optional[str] = Field(default=None, description="备注")


class VendorUpdateRequest(BaseModel):
    """厂商更新请求模型"""
    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    system_type: Optional[str] = Field(default=None, min_length=1, max_length=50)
    tier: Optional[str] = Field(default=None, description="厂商分级：A/B/C")
    contact: Optional[str] = Field(default=None, max_length=255)
    contact_email: Optional[str] = Field(default=None, max_length=255)
    contract_status: Optional[str] = Field(default=None)
    notes: Optional[str] = None


class VendorResponse(BaseModel):
    """厂商响应模型"""
    id: int
    name: str
    system_type: str
    tier: str
    contact: Optional[str] = None
    contact_email: Optional[str] = None
    contract_status: Optional[str] = None
    notes: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


class VendorListResponse(BaseModel):
    """厂商列表响应模型"""
    total: int
    vendors: List[VendorResponse]


# ---------------------------------------------------------------------------
# CRUD 路由
# ---------------------------------------------------------------------------

@router.post("", response_model=VendorResponse, status_code=201)
def create_vendor(
    vendor: VendorRequest,
    db=Depends(get_db),
):
    """
    创建新厂商记录。

    - **name**: 厂商名称（必填，唯一）
    - **system_type**: 系统类型（必填）
    - **tier**: 厂商分级（默认 C）
    - **contact**: 联系人
    - **contact_email**: 联系邮箱
    - **contract_status**: 合同状态（默认 pending）
    - **notes**: 备注
    """
    try:
        vendor_data = VendorCreateSchema(
            name=vendor.name,
            system_type=vendor.system_type,
            tier=vendor.tier,
            contact=vendor.contact,
            contact_email=vendor.contact_email,
            contract_status=vendor.contract_status,
            notes=vendor.notes,
        )
        created = VendorCRUD.create_vendor(db, vendor_data)
        return VendorResponse(**created.to_dict())
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    except Exception as e:
        if "UNIQUE constraint" in str(e) or "unique" in str(e).lower():
            raise HTTPException(status_code=400, detail=f"厂商名 '{vendor.name}' 已存在")
        raise HTTPException(status_code=500, detail=f"内部错误：{str(e)}")


@router.get("", response_model=VendorListResponse)
def list_vendors(
    tier: Optional[str] = Query(default=None, description="按 tier 过滤"),
    skip: int = Query(default=0, ge=0, description="分页偏移"),
    limit: int = Query(default=100, ge=1, le=500, description="分页限制"),
    db=Depends(get_db),
):
    """
    获取厂商列表。

    - **tier**: 可选，按厂商分级过滤（A/B/C）
    - **skip**: 分页偏移（默认 0）
    - **limit**: 分页限制（默认 100，最大 500）
    """
    vendors = VendorCRUD.list_vendors(db, tier=tier, skip=skip, limit=limit)
    total = VendorCRUD.count_vendors(db, tier=tier)
    return VendorListResponse(
        total=total,
        vendors=[VendorResponse(**v.to_dict()) for v in vendors],
    )


@router.get("/{vendor_id}", response_model=VendorResponse)
def get_vendor(
    vendor_id: int,
    db=Depends(get_db),
):
    """
    根据 ID 获取厂商详情。

    - **vendor_id**: 厂商 ID
    """
    vendor = VendorCRUD.get_vendor(db, vendor_id)
    if vendor is None:
        raise HTTPException(status_code=404, detail=f"厂商 ID {vendor_id} 不存在")
    return VendorResponse(**vendor.to_dict())


@router.put("/{vendor_id}", response_model=VendorResponse)
def update_vendor(
    vendor_id: int,
    updates: VendorUpdateRequest,
    db=Depends(get_db),
):
    """
    更新厂商信息。

    - **vendor_id**: 厂商 ID
    - 所有字段可选，只更新提供的字段
    """
    update_data = VendorUpdateSchema(
        name=updates.name,
        system_type=updates.system_type,
        tier=updates.tier,
        contact=updates.contact,
        contact_email=updates.contact_email,
        contract_status=updates.contract_status,
        notes=updates.notes,
    )
    try:
        updated = VendorCRUD.update_vendor(db, vendor_id, update_data)
        if updated is None:
            raise HTTPException(status_code=404, detail=f"厂商 ID {vendor_id} 不存在")
        return VendorResponse(**updated.to_dict())
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


@router.delete("/{vendor_id}", status_code=204)
def delete_vendor(
    vendor_id: int,
    db=Depends(get_db),
):
    """
    删除厂商记录。

    - **vendor_id**: 厂商 ID
    """
    deleted = VendorCRUD.delete_vendor(db, vendor_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"厂商 ID {vendor_id} 不存在")
    return None