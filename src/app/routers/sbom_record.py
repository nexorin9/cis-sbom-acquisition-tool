"""
FastAPI 路由：SBOM 记录台账 API

提供 SBOM 记录的创建、查询、列表、历史版本对比操作。
"""

from __future__ import annotations

from typing import Optional, List

from fastapi import APIRouter, HTTPException, Depends, Query
from pydantic import BaseModel, Field

from src.db.database import get_engine, get_session
from src.modules.m4_config_mgr.sbom_record_crud import (
    SBOMRecordCRUD,
    SBOMRecordCreateSchema,
    SBOMRecordUpdateSchema,
)


router = APIRouter(prefix="/api/v1/sbom/records", tags=["SBOM 记录台账"])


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

class SBOMRecordCreateRequest(BaseModel):
    """SBOM 记录创建请求模型"""
    vendor_id: int = Field(..., description="关联厂商 ID")
    format: str = Field(..., description="SBOM 格式：cyclonedx/spdx/excel")
    file_name: Optional[str] = Field(default=None, description="文件名")
    raw_content: Optional[str] = Field(default=None, description="原始内容（文本）")
    parsed_json: Optional[str] = Field(default=None, description="解析后的 JSON（文本存储）")
    component_count: int = Field(default=0, description="组件数量")
    validation_status: str = Field(default="unknown", description="验证状态：unknown/valid/invalid/partial")
    validation_message: Optional[str] = Field(default=None, description="验证消息")
    submitted_by: Optional[str] = Field(default=None, description="提交人")


class SBOMRecordUpdateRequest(BaseModel):
    """SBOM 记录更新请求模型"""
    validation_status: Optional[str] = Field(default=None, description="验证状态")
    validation_message: Optional[str] = Field(default=None, description="验证消息")
    submitted_by: Optional[str] = Field(default=None, description="提交人")


class SBOMRecordResponse(BaseModel):
    """SBOM 记录响应模型"""
    id: int
    vendor_id: int
    format: str
    file_name: Optional[str] = None
    component_count: int = 0
    validation_status: str = "unknown"
    validation_message: Optional[str] = None
    submitted_by: Optional[str] = None
    submitted_at: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None


class SBOMRecordListResponse(BaseModel):
    """SBOM 记录列表响应模型"""
    total: int
    records: List[SBOMRecordResponse]


class ComponentDiffItem(BaseModel):
    """组件差异项"""
    name: str
    version_a: Optional[str] = None
    version_b: Optional[str] = None
    component_a: Optional[dict] = None
    component_b: Optional[dict] = None


class SBOMDiffSummary(BaseModel):
    """版本对比摘要"""
    added_count: int
    removed_count: int
    version_changed_count: int
    same_count: int


class SBOMDiffResponse(BaseModel):
    """SBOM 版本对比响应模型"""
    record_a_id: int
    record_b_id: int
    added_components: List[dict]
    removed_components: List[dict]
    version_changed: List[dict]
    same_components: List[dict]
    summary: SBOMDiffSummary


# ---------------------------------------------------------------------------
# CRUD 路由
# ---------------------------------------------------------------------------

@router.post("", response_model=SBOMRecordResponse, status_code=201)
def create_sbom_record(
    record: SBOMRecordCreateRequest,
    db=Depends(get_db),
):
    """
    创建新 SBOM 记录。

    - **vendor_id**: 关联厂商 ID（必填）
    - **format**: SBOM 格式（必填）：cyclonedx/spdx/excel
    - **file_name**: 文件名
    - **raw_content**: 原始内容
    - **parsed_json**: 解析后的 JSON（文本存储）
    - **component_count**: 组件数量
    - **validation_status**: 验证状态（默认 unknown）
    - **validation_message**: 验证消息
    - **submitted_by**: 提交人
    """
    try:
        record_data = SBOMRecordCreateSchema(
            vendor_id=record.vendor_id,
            format=record.format,
            file_name=record.file_name,
            raw_content=record.raw_content,
            parsed_json=record.parsed_json,
            component_count=record.component_count,
            validation_status=record.validation_status,
            validation_message=record.validation_message,
            submitted_by=record.submitted_by,
        )
        created = SBOMRecordCRUD.create_record(db, record_data)
        return SBOMRecordResponse(**created.to_dict())
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"内部错误：{str(e)}")


@router.get("", response_model=SBOMRecordListResponse)
def list_sbom_records(
    vendor_id: int = Query(..., description="厂商 ID（必填）"),
    skip: int = Query(default=0, ge=0, description="分页偏移"),
    limit: int = Query(default=100, ge=1, le=500, description="分页限制"),
    db=Depends(get_db),
):
    """
    获取指定厂商的 SBOM 记录列表。

    - **vendor_id**: 厂商 ID（必填）
    - **skip**: 分页偏移（默认 0）
    - **limit**: 分页限制（默认 100，最大 500）
    """
    records = SBOMRecordCRUD.list_by_vendor(db, vendor_id, skip=skip, limit=limit)
    total = SBOMRecordCRUD.count_by_vendor(db, vendor_id)
    return SBOMRecordListResponse(
        total=total,
        records=[SBOMRecordResponse(**r.to_dict()) for r in records],
    )


@router.get("/latest", response_model=Optional[SBOMRecordResponse])
def get_latest_sbom_record(
    vendor_id: int = Query(..., description="厂商 ID（必填）"),
    db=Depends(get_db),
):
    """
    获取指定厂商的最新 SBOM 记录。

    - **vendor_id**: 厂商 ID（必填）
    """
    record = SBOMRecordCRUD.get_latest_by_vendor(db, vendor_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"厂商 {vendor_id} 无 SBOM 记录")
    return SBOMRecordResponse(**record.to_dict())


@router.get("/{record_id}", response_model=SBOMRecordResponse)
def get_sbom_record(
    record_id: int,
    db=Depends(get_db),
):
    """
    根据 ID 获取 SBOM 记录详情。

    - **record_id**: 记录 ID
    """
    record = SBOMRecordCRUD.get_record(db, record_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"SBOM 记录 ID {record_id} 不存在")
    return SBOMRecordResponse(**record.to_dict())


@router.put("/{record_id}", response_model=SBOMRecordResponse)
def update_sbom_record(
    record_id: int,
    updates: SBOMRecordUpdateRequest,
    db=Depends(get_db),
):
    """
    更新 SBOM 记录。

    - **record_id**: 记录 ID
    - **validation_status**: 验证状态
    - **validation_message**: 验证消息
    - **submitted_by**: 提交人
    """
    update_data = SBOMRecordUpdateSchema(
        validation_status=updates.validation_status,
        validation_message=updates.validation_message,
        submitted_by=updates.submitted_by,
    )
    try:
        updated = SBOMRecordCRUD.update_record(db, record_id, update_data)
        if updated is None:
            raise HTTPException(status_code=404, detail=f"SBOM 记录 ID {record_id} 不存在")
        return SBOMRecordResponse(**updated.to_dict())
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))


@router.delete("/{record_id}", status_code=204)
def delete_sbom_record(
    record_id: int,
    db=Depends(get_db),
):
    """
    删除 SBOM 记录。

    - **record_id**: 记录 ID
    """
    deleted = SBOMRecordCRUD.delete_record(db, record_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"SBOM 记录 ID {record_id} 不存在")
    return None


@router.get("/{record_id_a}/diff/{record_id_b}", response_model=SBOMDiffResponse)
def diff_sbom_records(
    record_id_a: int,
    record_id_b: int,
    db=Depends(get_db),
):
    """
    对比两个 SBOM 版本的差异。

    - **record_id_a**: 记录 A 的 ID
    - **record_id_b**: 记录 B 的 ID

    返回新增组件、移除组件、版本变化的组件列表。
    """
    diff_report = SBOMRecordCRUD.compare_sbom_versions(db, record_id_a, record_id_b)
    if diff_report is None:
        raise HTTPException(
            status_code=404,
            detail=f"SBOM 记录 ID {record_id_a} 或 {record_id_b} 不存在"
        )
    return SBOMDiffResponse(**diff_report.to_dict())