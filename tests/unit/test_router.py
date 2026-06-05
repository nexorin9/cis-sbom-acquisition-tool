"""
单元测试：M2 SBOM 解析引擎 - 格式自动识别路由器

覆盖三种格式自动识别、未知格式处理、路由正确性。
"""

import json
import sys
import os
from pathlib import Path

# 确保 src 模块可导入
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

import pytest

from src.modules.m2_parser.router import (
    RouterValidationReport,
    RouterParseResult,
    UnsupportedFormatError,
    detect_format,
    parse_sbom,
    get_supported_formats,
    get_format_for_extension,
)


# ---------------------------------------------------------------------------
# 辅助
# ---------------------------------------------------------------------------

DATA_DIR = project_root / "data"


def read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


# ---------------------------------------------------------------------------
# 测试：detect_format（扩展名 + magic bytes）
# ---------------------------------------------------------------------------

def test_detect_format_cyclonedx_json():
    """扩展名 .json + CycloneDX content → cyclonedx"""
    path = str(DATA_DIR / "sample_cyclonedx.json")
    content = read_bytes(path)
    assert detect_format(path, content) == "cyclonedx"


def test_detect_format_spdx_json():
    """扩展名 .json + SPDX content → spdx"""
    path = str(DATA_DIR / "sample_spdx.json")
    content = read_bytes(path)
    assert detect_format(path, content) == "spdx"


def test_detect_format_excel():
    """扩展名 .xlsx → excel"""
    path = str(DATA_DIR / "sample_excel.xlsx")
    content = read_bytes(path)
    assert detect_format(path, content) == "excel"


def test_detect_format_by_magic_unknown_ext():
    """未知扩展名，但 magic bytes 能识别为 cyclonedx"""
    path = "test.sbom"
    content = b'{"bomFormat": "CycloneDX", "specVersion": "1.5"}'
    assert detect_format(path, content) == "cyclonedx"


def test_detect_format_unknown():
    """无法识别 → unknown"""
    path = "test.foobar"
    content = b'{"some": "data"}'
    assert detect_format(path, content) == "unknown"


def test_detect_format_no_content():
    """无内容时按扩展名判断"""
    assert detect_format("test.json") == "cyclonedx"
    assert detect_format("test.xlsx") == "excel"
    assert detect_format("test.spdx") == "spdx"


# ---------------------------------------------------------------------------
# 测试：parse_sbom - CycloneDX
# ---------------------------------------------------------------------------

def test_parse_sbom_cyclonedx_json():
    """parse_sbom 正确路由 CycloneDX JSON 并返回统一 ParseResult"""
    path = str(DATA_DIR / "sample_cyclonedx.json")
    result = parse_sbom(path)

    assert isinstance(result, RouterParseResult)
    assert result.format == "cyclonedx"
    assert result.validation_report.format == "cyclonedx"
    assert isinstance(result.document.components, list)
    assert len(result.document.components) >= 1

    # 验证组件解析正确
    comp_names = {c.name for c in result.document.components}
    assert "log4j-core" in comp_names

    # 验证 to_dict
    d = result.to_dict()
    assert d["format"] == "cyclonedx"
    assert d["validation_report"]["valid"] is True


def test_parse_sbom_spdx_json():
    """parse_sbom 正确路由 SPDX JSON 并返回统一 ParseResult"""
    path = str(DATA_DIR / "sample_spdx.json")
    result = parse_sbom(path)

    assert isinstance(result, RouterParseResult)
    assert result.format == "spdx"
    assert result.validation_report.format == "spdx"
    assert isinstance(result.document.components, list)
    assert len(result.document.components) >= 1

    # 验证组件解析正确
    comp_names = {c.name for c in result.document.components}
    assert "react" in comp_names


def test_parse_sbom_excel():
    """parse_sbom 正确路由 Excel 文件并返回统一 ParseResult"""
    path = str(DATA_DIR / "sample_excel.xlsx")
    result = parse_sbom(path)

    assert isinstance(result, RouterParseResult)
    assert result.format == "excel"
    assert result.validation_report.format == "excel"
    assert isinstance(result.document.components, list)
    # 至少有 1 个组件（example-lib-a）
    assert len(result.document.components) >= 1


# ---------------------------------------------------------------------------
# 测试：parse_sbom - 未知格式
# ---------------------------------------------------------------------------

def test_parse_sbom_unknown_format_raises():
    """未知格式抛出 UnsupportedFormatError"""
    # 提供 content_bytes 使其能走到格式检测逻辑，而不是尝试打开不存在的文件
    content = b'{"some": "data"}'
    with pytest.raises(UnsupportedFormatError) as exc_info:
        parse_sbom("test.foobar", content_bytes=content)
    assert exc_info.value.format == "unknown"


# ---------------------------------------------------------------------------
# 测试：RouterValidationReport
# ---------------------------------------------------------------------------

def test_router_validation_report_to_dict():
    report = RouterValidationReport(
        valid=True,
        format="cyclonedx",
        version="1.5",
        missing_fields=[],
        warnings=["some warning"],
    )
    d = report.to_dict()
    assert d["valid"] is True
    assert d["format"] == "cyclonedx"
    assert d["version"] == "1.5"
    assert "some warning" in d["warnings"]


# ---------------------------------------------------------------------------
# 测试：RouterParseResult.to_dict()
# ---------------------------------------------------------------------------

def test_router_parse_result_to_dict():
    path = str(DATA_DIR / "sample_cyclonedx.json")
    result = parse_sbom(path)
    d = result.to_dict()

    assert "document" in d
    assert "format" in d
    assert "validation_report" in d
    assert d["validation_report"]["format"] == "cyclonedx"


# ---------------------------------------------------------------------------
# 测试：SUPPORTED_FORMATS / get_supported_formats()
# ---------------------------------------------------------------------------

def test_get_supported_formats():
    fmts = get_supported_formats()
    assert "cyclonedx" in fmts
    assert "spdx" in fmts
    assert "excel" in fmts


def test_get_format_for_extension():
    assert get_format_for_extension(".json") is not None
    assert get_format_for_extension(".xlsx") is not None
    assert get_format_for_extension(".foobar") is None