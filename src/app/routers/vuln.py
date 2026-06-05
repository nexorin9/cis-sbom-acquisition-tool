"""
FastAPI 路由：漏洞匹配 API

POST /api/v1/vuln/match - 对 SBOM 进行漏洞匹配并生成报告
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from src.config import get_settings
from src.modules.m2_parser.router import parse_sbom
from src.modules.m3_vuln_matcher.models import VulnDB
from src.modules.m3_vuln_matcher.version_matcher import match_components
from src.modules.m3_vuln_matcher.scorer import sort_vulns_by_risk
from src.modules.m3_vuln_matcher.report_generator import generate_html_report, generate_json_report
from src.modules.m3_vuln_matcher.alerter import check_and_alert

router = APIRouter(prefix="/api/v1/vuln", tags=["漏洞匹配"])


class VulnMatchRequest(BaseModel):
    """漏洞匹配请求模型"""
    sbom_document: Optional[dict] = None
    vuln_db_path: Optional[str] = None
    vendor_name: Optional[str] = "未知厂商"
    system_name: Optional[str] = "未知系统"
    report_format: Optional[str] = "json"


@router.post("/match")
async def match_vulns_endpoint(
    body: VulnMatchRequest,
) -> JSONResponse:
    """
    对 SBOM 进行漏洞匹配，生成风险评估报告。

    请求体（JSON）：
    - sbom_document: SBOM 文档字典（来自 parse_sbom 的 document 字段）
    - vuln_db_path: 漏洞库 JSON 文件路径
    - vendor_name: 厂商名称（用于报告）
    - system_name: 系统名称（用于报告）
    - report_format: 报告格式，html 或 json（默认 json）

    返回：
        {
            "report": "<HTML字符串或JSON dict>",
            "summary": {"total": N, "critical": N, "high": N, "medium": N, "low": N},
            "alerts_sent": N
        }
    """
    # 参数验证
    if body.sbom_document is None:
        raise HTTPException(
            status_code=400,
            detail="sbom_document 不能为空",
        )

    if body.vuln_db_path is None or not body.vuln_db_path.strip():
        raise HTTPException(
            status_code=400,
            detail="vuln_db_path 不能为空",
        )

    report_format = (body.report_format or "json").lower()
    if report_format not in ("html", "json"):
        raise HTTPException(
            status_code=400,
            detail="report_format 必须为 html 或 json",
        )

    try:
        # 加载漏洞库
        vuln_db_instance = VulnDB()
        loaded = vuln_db_instance.load_from_json(body.vuln_db_path)

        # 从 SBOM document 构建组件列表
        # sbom_document 是 parse_sbom 返回的 document 字段
        components = []
        comps_data = body.sbom_document.get("components", []) if body.sbom_document else []
        for comp_dict in comps_data:
            from src.models.sbom import Component
            comp = Component.from_dict(comp_dict)
            components.append(comp)

        # 匹配漏洞
        matches = match_components(components, vuln_db_instance)

        # 评分排序
        settings = get_settings()
        business_weight = settings.scoring.business_impact_weight
        sorted_matches = sort_vulns_by_risk(matches, business_impact_weight=business_weight)

        # 生成报告
        generated_at = datetime.now()
        if report_format == "html":
            report = generate_html_report(
                sorted_matches, body.vendor_name, body.system_name, generated_at
            )
        else:
            report = generate_json_report(
                sorted_matches, body.vendor_name, body.system_name, generated_at
            )

        # 触发告警
        alerts_sent = 0
        if settings.alerting.enabled:
            alerts_sent = check_and_alert(sorted_matches, body.vendor_name, body.system_name)

        # 统计摘要
        total = len(sorted_matches)
        critical = sum(1 for m in sorted_matches if m.severity == "Critical")
        high = sum(1 for m in sorted_matches if m.severity == "High")
        medium = sum(1 for m in sorted_matches if m.severity == "Medium")
        low = sum(1 for m in sorted_matches if m.severity == "Low")

        return JSONResponse(
            content={
                "report": report,
                "summary": {
                    "total": total,
                    "critical": critical,
                    "high": high,
                    "medium": medium,
                    "low": low,
                },
                "alerts_sent": alerts_sent,
            },
            media_type="application/json",
        )

    except FileNotFoundError as e:
        raise HTTPException(
            status_code=400,
            detail=f"漏洞库文件不存在：{str(e)}",
        )
    except json.JSONDecodeError as e:
        raise HTTPException(
            status_code=422,
            detail=f"SBOM 文档 JSON 解析失败：{str(e)}",
        )
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"内部错误：{str(e)}",
        )
