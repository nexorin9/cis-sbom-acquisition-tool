"""
M1 合同条款生成器：厂商回复校验

接收厂商提交的 SBOM 文件，使用 M2 解析器校验格式合规性，
输出「格式合规/字段缺失/完全不合规」三档校验结论。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from src.modules.m2_parser.router import parse_sbom, UnsupportedFormatError


# ---------------------------------------------------------------------------
# 校验结论级别
# ---------------------------------------------------------------------------

# A级：完全合规
COMPLIANCE_LEVEL_A = "A"
# B级：字段缺失可接受
COMPLIANCE_LEVEL_B = "B"
# C级：完全不合规
COMPLIANCE_LEVEL_C = "C"

# 关键字段：缺失这些字段视为不合规
CRITICAL_COMPONENT_FIELDS = ["name"]  # 组件名是最关键的

# 非关键字段：缺失这些不影响合规等级判定
NON_CRITICAL_COMPONENT_FIELDS = [
    "version",
    "license",
    "purl",
    "hashes",
    "description",
    "group",
]


# ---------------------------------------------------------------------------
# 校验结论数据模型
# ---------------------------------------------------------------------------


@dataclass
class ValidationConclusion:
    """厂商 SBOM 回复校验结论"""

    level: str  # "A" / "B" / "C"
    vendor_name: str
    sbom_file: str
    format: Optional[str] = None
    valid: bool = False
    component_count: int = 0
    missing_fields: list[str] = field(default_factory=list)
    remediation_suggestions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "level": self.level,
            "vendor_name": self.vendor_name,
            "sbom_file": self.sbom_file,
            "format": self.format,
            "valid": self.valid,
            "component_count": self.component_count,
            "missing_fields": self.missing_fields,
            "remediation_suggestions": self.remediation_suggestions,
        }


# ---------------------------------------------------------------------------
# 校验逻辑
# ---------------------------------------------------------------------------


def _classify_missing_fields(
    missing_fields: list[str],
    component_count: int,
) -> tuple[str, list[str]]:
    """
    根据缺失字段判断合规等级。

    Returns:
        (level, remediation_suggestions)
    """
    if component_count == 0:
        return COMPLIANCE_LEVEL_C, ["文件中未找到任何组件，请确认 SBOM 格式是否正确"]

    # 关键字段缺失 → C级
    critical_missing = [f for f in missing_fields if f in CRITICAL_COMPONENT_FIELDS]
    if critical_missing:
        return (
            COMPLIANCE_LEVEL_C,
            [
                f"必填字段缺失：{', '.join(critical_missing)}。",
                "请在 SBOM 中补全组件名称（name）字段后重新提交。",
            ],
        )

    # 非关键字段缺失但组件数量正常 → B级
    non_critical_missing = [f for f in missing_fields if f in NON_CRITICAL_COMPONENT_FIELDS]
    if non_critical_missing:
        suggestions = [
            f"建议补充以下非必填字段以提升完整性：{', '.join(set(non_critical_missing))}。",
            "当前 SBOM 可接受，但建议补充完整以获得 A 级合规认定。",
        ]
        return COMPLIANCE_LEVEL_B, suggestions

    # 无缺失字段 → A级
    return COMPLIANCE_LEVEL_A, []


def validate_vendor_reply(
    vendor_name: str,
    sbom_file_path: str,
) -> ValidationConclusion:
    """
    校验厂商提交的 SBOM 文件合规性。

    Args:
        vendor_name: 厂商名称（用于结论报告）
        sbom_file_path: SBOM 文件路径

    Returns:
        ValidationConclusion: 包含合规等级、缺失字段、整改建议
    """
    try:
        result = parse_sbom(sbom_file_path)
    except UnsupportedFormatError:
        return ValidationConclusion(
            level=COMPLIANCE_LEVEL_C,
            vendor_name=vendor_name,
            sbom_file=sbom_file_path,
            format=None,
            valid=False,
            component_count=0,
            missing_fields=[],
            remediation_suggestions=[
                "文件格式无法识别，请提交 CycloneDX JSON/XML、SPDX JSON/Tag:Value 或 Excel 格式的 SBOM。",
            ],
        )
    except Exception:
        return ValidationConclusion(
            level=COMPLIANCE_LEVEL_C,
            vendor_name=vendor_name,
            sbom_file=sbom_file_path,
            format=None,
            valid=False,
            component_count=0,
            missing_fields=[],
            remediation_suggestions=[
                "文件解析失败，请检查文件内容是否为有效的 SBOM 格式。",
            ],
        )

    # 统计组件数量
    doc = result.document
    component_count = len(doc.components) if doc else 0

    # 获取缺失字段
    missing_fields = result.validation_report.missing_fields or []

    # 合规判定
    if not result.validation_report.valid:
        # 格式校验不通过 → C级
        level = COMPLIANCE_LEVEL_C
        suggestions = [
            "SBOM 格式校验未通过，请对照 CISA SBOM 条款确认必填字段。",
        ]
        if missing_fields:
            suggestions.insert(0, f"缺失必填字段：{', '.join(missing_fields)}。")
    else:
        # 格式校验通过 → 根据缺失字段分类
        level, suggestions = _classify_missing_fields(missing_fields, component_count)

    return ValidationConclusion(
        level=level,
        vendor_name=vendor_name,
        sbom_file=sbom_file_path,
        format=result.format,
        valid=result.validation_report.valid,
        component_count=component_count,
        missing_fields=missing_fields,
        remediation_suggestions=suggestions,
    )