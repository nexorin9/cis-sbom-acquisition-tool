"""
FastAPI 路由：合同生成 API

POST /api/v1/contract/generate - 生成 SBOM 交付要求合同附件
"""

from __future__ import annotations

import os
import tempfile
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

# 导入合同生成模块
from src.modules.m1_contract.template_builder import render_contract, ContractTemplate

router = APIRouter(prefix="/api/v1/contract", tags=["合同生成"])


# 合法的系统类型
VALID_SYSTEM_TYPES = {"his", "emr", "手麻", "icu", "输血", "lis", "ris", "pacs"}


class ContractGenerateRequest:
    """合同生成请求模型（用于文档）"""

    def __init__(
        self,
        vendor_name: str,
        system_name: str,
        system_type: str,
        compliance_level: Optional[str] = "B",
        delivery_date: Optional[str] = None,
    ):
        self.vendor_name = vendor_name
        self.system_name = system_name
        self.system_type = system_type
        self.compliance_level = compliance_level or "B"
        self.delivery_date = delivery_date


@router.post(
    "/generate",
    responses={
        200: {
            "content": {
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document": {
                    "example": "binary"
                }
            },
            "description": "SBOM 合同附件 Word 文档",
        },
        400: {"description": "参数缺失或无效"},
        500: {"description": "生成失败"},
    },
)
async def generate_contract_endpoint(
    vendor_name: str,
    system_name: str,
    system_type: str,
    compliance_level: Optional[str] = "B",
    delivery_date: Optional[str] = None,
) -> FileResponse:
    """
    生成 SBOM 交付要求合同附件 Word 文档。

    Args:
        vendor_name: 供应商名称
        system_name: 系统名称（如"手麻系统"）
        system_type: 系统类型（his/emr/手麻/icu/输血/lis/ris/pacs）
        compliance_level: 合规等级（A/B/C），默认为 B
        delivery_date: 交付截止日期（YYYY-MM-DD），默认为签署日起30天

    Returns:
        Word 文档文件流（.docx）
    """
    # 验证必填参数
    if not vendor_name or not vendor_name.strip():
        raise HTTPException(
            status_code=400,
            detail="vendor_name 不能为空",
        )

    if not system_name or not system_name.strip():
        raise HTTPException(
            status_code=400,
            detail="system_name 不能为空",
        )

    if not system_type or not system_type.strip():
        raise HTTPException(
            status_code=400,
            detail="system_type 不能为空",
        )

    # 验证合规等级
    if compliance_level:
        compliance_level = compliance_level.upper()
        if compliance_level not in ("A", "B", "C"):
            raise HTTPException(
                status_code=400,
                detail=f"无效的 compliance_level：{compliance_level}，有效值：A/B/C",
            )

    # 验证交付日期格式
    if delivery_date:
        try:
            datetime.strptime(delivery_date, "%Y-%m-%d")
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail=f"无效的 delivery_date 格式：{delivery_date}，应为 YYYY-MM-DD",
            )

    try:
        # 创建临时文件
        temp_dir = tempfile.gettempdir()
        file_name = f"SBOM合同_{vendor_name}_{system_name}_{datetime.now().strftime('%Y%m%d%H%M%S')}.docx"
        output_path = os.path.join(temp_dir, file_name)

        # 生成合同文档
        result_path = render_contract(
            vendor_name=vendor_name.strip(),
            system_name=system_name.strip(),
            system_type=system_type.strip().lower(),
            output_path=output_path,
            delivery_date=delivery_date,
            compliance_level=compliance_level or "B",
        )

        # 返回文件
        return FileResponse(
            path=result_path,
            filename=f"SBOM合同_{vendor_name}_{system_name}.docx",
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        )

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"合同生成失败：{str(e)}",
        )