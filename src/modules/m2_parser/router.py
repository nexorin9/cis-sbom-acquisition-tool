"""
M2 SBOM 解析引擎：格式自动识别路由器

根据文件扩展名和内容 magic bytes 自动路由到 CycloneDX/SPDX/Excel 解析器，
统一输出标准化 ParseResult 与校验报告。
"""

from __future__ import annotations

import json
import os
from typing import Optional

from src.modules.m2_parser import cyclonedx_parser
from src.modules.m2_parser import spdx_parser
from src.modules.m2_parser import excel_parser


# ---------------------------------------------------------------------------
# 统一 ValidationReport（跨格式）
# ---------------------------------------------------------------------------


class RouterValidationReport:
    """统一校验报告（适用于所有格式）"""

    def __init__(
        self,
        valid: bool,
        format: str,  # "cyclonedx" / "spdx" / "excel"
        version: Optional[str] = None,
        missing_fields: list[str] | None = None,
        warnings: list[str] | None = None,
    ):
        self.valid = valid
        self.format = format
        self.version = version
        self.missing_fields = missing_fields or []
        self.warnings = warnings or []

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "format": self.format,
            "version": self.version,
            "missing_fields": self.missing_fields,
            "warnings": self.warnings,
        }


# ---------------------------------------------------------------------------
# 统一 ParseResult（跨格式）
# ---------------------------------------------------------------------------


class RouterParseResult:
    """统一解析结果包装器"""

    def __init__(
        self,
        document, # SBOMDocumentSchema
        format: str,
        validation_report: RouterValidationReport,
        source_file: Optional[str] = None,
    ):
        self.document = document
        self.format = format
        self.validation_report = validation_report
        self.source_file = source_file

    def to_dict(self) -> dict:
        return {
            "document": (
                self.document.model_dump()
                if hasattr(self.document, "model_dump")
                else {}
            ),
            "format": self.format,
            "validation_report": self.validation_report.to_dict(),
            "source_file": self.source_file,
        }


# ---------------------------------------------------------------------------
# 格式检测
# ---------------------------------------------------------------------------


def _detect_by_magic(content_bytes: bytes) -> Optional[str]:
    """
    通过文件内容 magic bytes 判断格式。

    Returns:
        "cyclonedx_json" / "cyclonedx_xml" / "spdx_json" / "spdx_tagvalue" / "excel" / None
    """
    if not content_bytes:
        return None

    # 尝试解析为 JSON
    try:
        # 只读前4KB 做格式检测，避免读整个大文件
        sample = content_bytes[:4096]
        data = json.loads(sample.decode("utf-8", errors="ignore"))

        # CycloneDX JSON 特征：必须有 bomFormat 或 format字段
        if "bomFormat" in data or "format" in data:
            return "cyclonedx_json"

        # SPDX JSON 特征：必须有 spdxVersion字段
        if "spdxVersion" in data or "spdxversion" in data:
            return "spdx_json"

    except (json.JSONDecodeError, UnicodeDecodeError):
        pass

    # XML 检测：检查是否以 <?xml 或 < 开头
    text_start = content_bytes[:64].decode("utf-8", errors="ignore").strip()
    if text_start.startswith("<?xml") or text_start.startswith("<"):
        # CycloneDX XML 有<bom 或带命名空间的 bom
        if "bom" in text_start.lower() or "cyclonedx" in text_start.lower():
            return "cyclonedx_xml"
        # SPDX Tag:Value 以文本行为主
        if any(
            tag in text_start
            for tag in ("SPDXVersion", "PackageName", "DocumentName")
        ):
            return "spdx_tagvalue"

    # Excel (.xlsx) 检测：ZIP magic bytes (PK)
    if content_bytes[:2] == b"PK":
        return "excel"

    return None


def detect_format(file_path: str, content_bytes: Optional[bytes] = None) -> str:
    """
    根据文件扩展名和内容 magic bytes 判断 SBOM 格式。

    Args:
        file_path: 文件路径（用于扩展名检测）
        content_bytes: 文件内容字节（用于 magic bytes 检测，可选）

    Returns:
        "cyclonedx" / "spdx" / "excel" / "unknown"
    """
    ext = os.path.splitext(file_path)[1].lower()

    if ext in (".json", ):
        # JSON 文件：进一步通过内容区分 CycloneDX 和 SPDX
        if content_bytes is not None:
            detected = _detect_by_magic(content_bytes)
            if detected in ("cyclonedx_json",):
                return "cyclonedx"
            if detected in ("spdx_json",):
                return "spdx"
        # 扩展名为 .json：优先 CycloneDX
        return "cyclonedx"

    if ext in (".xml", ".cdx"):
        return "cyclonedx"

    if ext in (".spdx", ".spdx.tv", ".txt"):
        # Tag:Value 或纯文本格式
        if content_bytes is not None:
            detected = _detect_by_magic(content_bytes)
            if detected == "spdx_tagvalue":
                return "spdx"
        return "spdx"

    if ext in (".xlsx", ".xls", ".excel", ".xlsm"):
        return "excel"

    # 未知扩展名：尝试 magic bytes
    if content_bytes is not None:
        detected = _detect_by_magic(content_bytes)
        if detected in ("cyclonedx_json", "cyclonedx_xml"):
            return "cyclonedx"
        if detected in ("spdx_json", "spdx_tagvalue"):
            return "spdx"
        if detected == "excel":
            return "excel"

    return "unknown"


# ---------------------------------------------------------------------------
# 主解析入口
# ---------------------------------------------------------------------------


class UnsupportedFormatError(Exception):
    """不支持的 SBOM 格式"""

    def __init__(self, format: str):
        self.format = format
        super().__init__(f"Unsupported SBOM format: {format}")


def parse_sbom(
    file_path: str,
    content_bytes: Optional[bytes] = None,
) -> RouterParseResult:
    """
    SBOM 解析主入口，根据格式自动路由到对应解析器。

    Args:
        file_path: SBOM 文件路径
        content_bytes: 文件内容字节（若未提供则从 file_path 读取）

    Returns:
        RouterParseResult: 统一解析结果

    Raises:
        UnsupportedFormatError: 未知格式
    """
    if content_bytes is None:
        with open(file_path, "rb") as f:
            content_bytes = f.read()

    fmt = detect_format(file_path, content_bytes)

    if fmt == "unknown":
        raise UnsupportedFormatError("unknown")

    source_file = os.path.basename(file_path)

    if fmt == "cyclonedx":
        # 尝试 JSON，失败则尝试 XML
        text_content = content_bytes.decode("utf-8", errors="replace")
        try:
            result = cyclonedx_parser.parse_cyclonedx_json(text_content, source_file)
        except Exception:
            # 降级到 XML
            result = cyclonedx_parser.parse_cyclonedx_xml(
                content_bytes
                if isinstance(content_bytes, str)
                else text_content,
                source_file,
            )

        return RouterParseResult(
            document=result.document,
            format=result.format,
            validation_report=RouterValidationReport(
                valid=result.validation_report.valid,
                format=result.format,
                version=getattr(result.validation_report, "version", None),
                missing_fields=result.validation_report.missing_fields,
                warnings=result.validation_report.warnings,
            ),
            source_file=source_file,
        )

    if fmt == "spdx":
        # 尝试 JSON，失败则尝试 Tag:Value
        text_content = content_bytes.decode("utf-8", errors="replace")
        try:
            result = spdx_parser.parse_spdx_json(text_content, source_file)
        except Exception:
            # 降级到 Tag:Value
            result = spdx_parser.parse_spdx_tagvalue(text_content, source_file)

        return RouterParseResult(
            document=result.document,
            format=result.format,
            validation_report=RouterValidationReport(
                valid=result.validation_report.valid,
                format=result.format,
                version=getattr(result.validation_report, "version", None),
                missing_fields=result.validation_report.missing_fields,
                warnings=result.validation_report.warnings,
            ),
            source_file=source_file,
        )

    if fmt == "excel":
        result = excel_parser.parse_excel(file_path, source_file)

        return RouterParseResult(
            document=result.document,
            format=result.format,
            validation_report=RouterValidationReport(
                valid=result.validation_report.valid,
                format=result.format,
                version=None,
                missing_fields=result.validation_report.missing_fields,
                warnings=result.validation_report.warnings,
            ),
            source_file=source_file,
        )

    # 不应该走到这里（detect_format 已覆盖所有情况）
    raise UnsupportedFormatError(fmt)


# ---------------------------------------------------------------------------
# 路由注册表（用于 CLI/API 暴露支持格式列表）
# ---------------------------------------------------------------------------

SUPPORTED_FORMATS = ["cyclonedx", "spdx", "excel"]
SUPPORTED_EXTENSIONS = {
    ".json": "cyclonedx (or spdx if content is SPDX)",
    ".xml": "cyclonedx",
    ".cdx": "cyclonedx",
    ".spdx": "spdx (Tag:Value)",
    ".spdx.tv": "spdx (Tag:Value)",
    ".txt": "spdx (Tag:Value)",
    ".xlsx": "excel",
    ".xls": "excel",
    ".xlsm": "excel",
}


def get_supported_formats() -> list[str]:
    """返回支持的格式列表"""
    return SUPPORTED_FORMATS.copy()


def get_format_for_extension(ext: str) -> Optional[str]:
    """根据扩展名返回格式名称"""
    return SUPPORTED_EXTENSIONS.get(ext.lower())