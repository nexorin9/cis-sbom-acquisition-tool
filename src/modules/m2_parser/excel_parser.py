"""
M2 SBOM 解析引擎：Excel 手工表格解析器

处理供应商手工填写的 Excel 文件，
输出统一 SBOMDocumentSchema（可能字段不完整）。
"""

from __future__ import annotations

import json
import warnings
from datetime import datetime
from typing import Optional

from openpyxl import load_workbook
from openpyxl.utils import get_column_letter

from src.models.sbom import (
    SBOMDocument,
    SBOMDocumentSchema,
    Component,
)

# ---------------------------------------------------------------------------
# 内部类型
# ---------------------------------------------------------------------------


class ExcelValidationReport:
    """Excel 格式校验报告"""

    def __init__(
        self,
        valid: bool,
        sheet_name: Optional[str] = None,
        total_rows: int = 0,
        parsed_rows: int = 0,
        missing_fields: list[str] | None = None,
        warnings: list[str] | None = None,
    ):
        self.valid = valid
        self.sheet_name = sheet_name
        self.total_rows = total_rows
        self.parsed_rows = parsed_rows
        self.missing_fields = missing_fields or []
        self.warnings = warnings or []

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "sheet_name": self.sheet_name,
            "total_rows": self.total_rows,
            "parsed_rows": self.parsed_rows,
            "missing_fields": self.missing_fields,
            "warnings": self.warnings,
        }


class ParseResult:
    """解析结果包装器"""

    def __init__(
        self,
        document: SBOMDocumentSchema,
        format: str,
        validation_report: ExcelValidationReport,
        source_file: Optional[str] = None,
    ):
        self.document = document
        self.format = format
        self.validation_report = validation_report
        self.source_file = source_file

    def to_dict(self) -> dict:
        return {
            "document": self.document.model_dump() if hasattr(self.document, "model_dump") else {},
            "format": self.format,
            "validation_report": self.validation_report.to_dict(),
            "source_file": self.source_file,
        }


# ---------------------------------------------------------------------------
# 列名标准化
# ---------------------------------------------------------------------------

# 常见列名变体（统一映射到标准字段）
_NAME_VARIANTS = {
    "name", "component", "component_name", "componentname",
    "组件名", "组件名称", "组件", "名称", "软件名称", "软件名",
    "library", "library_name", "package",
}
_VERSION_VARIANTS = {
    "version", "ver", "v", "version_no", "versionnumber",
    "版本", "版本号", "版本号/号",
}
_LICENSE_VARIANTS = {
    "license", "licence", "license_id", "spdx_license",
    "许可证", "许可", "许可协议", "开源许可证",
}
_VENDOR_VARIANTS = {
    "vendor", "supplier", "manufacturer", "provider",
    "厂商", "供应商", "制造商", "出品方",
}
_DESCRIPTION_VARIANTS = {
    "description", "desc", "note", "notes",
    "描述", "说明", "备注", "注释",
}
_PURL_VARIANTS = {
    "purl", "package_url", "packageurl",
    "url", "链接",
}
_HASH_VARIANTS = {
    "hash", "hashes", "sha256", "sha1", "md5",
    "哈希", "哈希值",
}


def _normalize_column_name(col_name: str) -> Optional[str]:
    """将列名标准化为标准字段名"""
    if not col_name:
        return None
    normalized = col_name.strip().lower()
    if not normalized:
        return None

    if normalized in _NAME_VARIANTS:
        return "name"
    if normalized in _VERSION_VARIANTS:
        return "version"
    if normalized in _LICENSE_VARIANTS:
        return "license"
    if normalized in _VENDOR_VARIANTS:
        return "vendor"
    if normalized in _DESCRIPTION_VARIANTS:
        return "description"
    if normalized in _PURL_VARIANTS:
        return "purl"
    if normalized in _HASH_VARIANTS:
        return "hash"
    return None


def _build_column_map(headers: list[str]) -> dict[str, int]:
    """根据表头行构建列名→列索引映射"""
    col_map: dict[str, int] = {}
    for idx, header in enumerate(headers):
        std_name = _normalize_column_name(header)
        if std_name and std_name not in col_map:
            col_map[std_name] = idx
    return col_map


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------


def _read_headers(ws) -> list[str]:
    """读取表头行（处理合并单元格）

    策略：若第1行超过一半单元格为空/空白，尝试读第2行作为表头
    （应对"第一行完全合并为标题"的情况）
    """
    max_col = ws.max_column

    def _read_row(row_num: int) -> list[str]:
        headers = []
        for col in range(1, max_col + 1):
            cell = ws.cell(row=row_num, column=col)
            value = cell.value
            if value is not None:
                headers.append(str(value).strip())
            else:
                merged_val = None
                if ws.merged_cells:
                    for merged_range in ws.merged_cells.ranges:
                        if cell.coordinate in merged_range:
                            top_left = ws.cell(row=merged_range.min_row, column=merged_range.min_col)
                            merged_val = top_left.value
                            break
                headers.append(str(merged_val).strip() if merged_val else "")
        return headers

    row1 = _read_row(1)
    row1_empty = sum(1 for h in row1 if not h)
    if row1_empty > max_col // 2:
        # 第一行过半为空，可能整个行都是合并单元格标题，尝试第2行
        row2 = _read_row(2)
        row2_empty = sum(1 for h in row2 if not h)
        if row2_empty <= max_col // 2:
            return row2

    return row1


def _is_empty_row(row_values: list) -> bool:
    """判断是否为空行（所有单元格为空）"""
    return all(v is None or str(v).strip() == "" for v in row_values)


def _parse_row(ws, row_idx: int, col_map: dict[str, int]) -> dict:
    """按列映射解析单行数据"""
    result: dict[str, str | None] = {
        "name": None,
        "version": None,
        "license": None,
        "vendor": None,
        "description": None,
        "purl": None,
        "hash": None,
    }

    for field_name, col_idx in col_map.items():
        cell = ws.cell(row=row_idx, column=col_idx + 1)  # openpyxl 列从1开始
        value = cell.value
        if value is not None and str(value).strip() != "":
            result[field_name] = str(value).strip()

    return result


def _build_hash_map(hash_str: str) -> dict[str, str]:
    """从哈希字符串构建哈希字典"""
    hash_map: dict[str, str] = {}
    if not hash_str:
        return hash_map
    # 尝试解析常见格式：alg:value, alg:value, 或纯十六进制
    parts = hash_str.replace(" ", ",").split(",")
    for part in parts:
        part = part.strip()
        if not part:
            continue
        if ":" in part:
            alg, val = part.split(":", 1)
            hash_map[alg.upper().strip()] = val.strip().lower()
        else:
            # 假设为纯 SHA-256
            if len(part) == 64:
                hash_map["SHA-256"] = part.lower()
            elif len(part) == 40:
                hash_map["SHA-1"] = part.lower()
            elif len(part) == 32:
                hash_map["MD5"] = part.lower()
    return hash_map


def _extract_components(rows_data: list[dict]) -> list[Component]:
    """将解析的行数据转换为 Component 列表"""
    components: list[Component] = []
    for row in rows_data:
        name = row.get("name")
        if not name:
            continue

        hash_map = {}
        if row.get("hash"):
            hash_map = _build_hash_map(row["hash"])

        components.append(
            Component(
                name=name.strip(),
                version=row.get("version", "").strip() if row.get("version") else None,
                license=row.get("license", "").strip() if row.get("license") else None,
                purl=row.get("purl", "").strip() if row.get("purl") else None,
                hashes=hash_map,
                description=row.get("description", "").strip() if row.get("description") else None,
            )
        )
    return components


def _validate_excel(
    col_map: dict[str, int],
    rows_data: list[dict],
    sheet_name: str,
) -> ExcelValidationReport:
    """校验 Excel 必填字段"""
    missing: list[str] = []
    warns: list[str] = []

    if "name" not in col_map:
        missing.append("name（组件名）列未找到")

    total_rows = len(rows_data)
    parsed_rows = sum(1 for r in rows_data if r.get("name"))

    if total_rows > 0 and parsed_rows == 0:
        warns.append("所有行组件名称为空，无法解析有效组件")

    valid = len(missing) == 0

    return ExcelValidationReport(
        valid=valid,
        sheet_name=sheet_name,
        total_rows=total_rows,
        parsed_rows=parsed_rows,
        missing_fields=missing,
        warnings=warns,
    )


# ---------------------------------------------------------------------------
# 主解析函数
# ---------------------------------------------------------------------------


def parse_excel(file_path: str, source_file: Optional[str] = None) -> ParseResult:
    """
    解析 Excel 手工 SBOM 表格。

    Args:
        file_path: Excel 文件路径（.xlsx）
        source_file: 来源文件名（用于溯源）

    Returns:
        ParseResult: 包含 SBOMDocumentSchema 和校验报告
    """
    wb = load_workbook(file_path, data_only=True)
    ws = wb.active
    sheet_name = ws.title

    # 读取表头
    headers = _read_headers(ws)
    if not headers:
        wb.close()
        raise ValueError(f"Excel 文件 {file_path} 表头行为空")

    # 构建列映射
    col_map = _build_column_map(headers)

    # 解析数据行
    rows_data: list[dict] = []
    max_row = ws.max_row
    for row_idx in range(2, max_row + 1):  # 跳过表头行
        row_values = [ws.cell(row=row_idx, column=col).value for col in range(1, ws.max_column + 1)]
        if _is_empty_row(row_values):
            continue
        row_data = _parse_row(ws, row_idx, col_map)
        rows_data.append(row_data)

    wb.close()

    # 构建组件列表
    components = _extract_components(rows_data)

    # 校验
    validation = _validate_excel(col_map, rows_data, sheet_name)

    # 构建文档
    doc = SBOMDocument(
        metadata={"sheet_name": sheet_name, "headers": headers},
        components=components,
        format="excel",
        source_file=source_file,
    )
    doc.deduplicate_components()

    schema = SBOMDocumentSchema.from_domain(doc)

    return ParseResult(
        document=schema,
        format="excel",
        validation_report=validation,
        source_file=source_file,
    )


def get_field_missing_report(result: ParseResult) -> dict:
    """
    生成字段缺失报告（JSON）。

    列出哪些必填字段为空，以及各组件的缺失情况。
    """
    report: dict[str, object] = {
        "format": result.format,
        "source_file": result.source_file,
        "validation": result.validation_report.to_dict(),
        "components": [],
    }

    if not hasattr(result.document, "components"):
        return report

    for comp in result.document.components:
        missing_fields = []
        if not comp.name:
            missing_fields.append("name")
        if not comp.version:
            missing_fields.append("version")
        if not comp.license:
            missing_fields.append("license")

        report["components"].append({
            "name": comp.name,
            "version": comp.version,
            "missing_fields": missing_fields,
        })

    return report