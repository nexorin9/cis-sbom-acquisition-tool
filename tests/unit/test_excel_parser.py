"""
单元测试：Excel 手工表格解析器

覆盖正常解析、空字段、部分行缺失、列名变体等边界情况。
"""

import json
import sys
import os
from pathlib import Path

# 确保 src 模块可导入
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

import pytest
from openpyxl import Workbook

from src.modules.m2_parser.excel_parser import (
    ExcelValidationReport,
    ParseResult,
    parse_excel,
    get_field_missing_report,
    _normalize_column_name,
    _build_column_map,
    _build_hash_map,
    _is_empty_row,
)


# ---------------------------------------------------------------------------
# 合成测试数据
# ---------------------------------------------------------------------------

def create_excel_file(data: list[dict], headers: list[str], file_path: str) -> None:
    """辅助函数：创建测试用 Excel 文件"""
    wb = Workbook()
    ws = wb.active
    ws.title = "SBOM"

    # 写入表头
    for col_idx, header in enumerate(headers, start=1):
        ws.cell(row=1, column=col_idx, value=header)

    # 写入数据行
    for row_idx, row_data in enumerate(data, start=2):
        for col_idx, header in enumerate(headers, start=1):
            value = row_data.get(header, "")
            ws.cell(row=row_idx, column=col_idx, value=value)

    wb.save(file_path)
    wb.close()


def create_excel_with_merged_headers(file_path: str) -> None:
    """创建带合并表头单元格的 Excel 文件"""
    wb = Workbook()
    ws = wb.active
    ws.title = "SBOM"

    # 第一行：部分合并的表头
    ws.merge_cells("A1:B1")
    ws.cell(row=1, column=1, value="组件信息")
    ws.cell(row=1, column=3, value="版本")
    ws.cell(row=1, column=4, value="许可证")

    # 第二行：具体列名
    ws.cell(row=2, column=1, value="名称")
    ws.cell(row=2, column=2, value="描述")
    ws.cell(row=2, column=3, value="版本号")
    ws.cell(row=2, column=4, value="许可协议")

    # 数据行
    ws.cell(row=3, column=1, value="example-component-a")
    ws.cell(row=3, column=2, value="示例组件A")
    ws.cell(row=3, column=3, value="1.0.0")
    ws.cell(row=3, column=4, value="Apache-2.0")

    wb.save(file_path)
    wb.close()


def create_excel_all_merged_header(file_path: str) -> None:
    """创建表头完全合并的 Excel（仅一行表头的情况）"""
    wb = Workbook()
    ws = wb.active
    ws.title = "SBOM"

    # 整个表头行合并
    ws.merge_cells("A1:D1")
    ws.cell(row=1, column=1, value="SBOM 组件列表")

    # 数据行直接从第2行开始
    ws.cell(row=2, column=1, value="example-component-a")
    ws.cell(row=2, column=2, value="1.0.0")
    ws.cell(row=2, column=3, value="Apache-2.0")
    ws.cell(row=2, column=4, value="示例描述")

    wb.save(file_path)
    wb.close()


# ---------------------------------------------------------------------------
# 测试：列名标准化
# ---------------------------------------------------------------------------

class TestNormalizeColumnName:
    def test_name_variants(self):
        for variant in ["name", "组件名称", "组件", "library_name", "component"]:
            assert _normalize_column_name(variant) == "name"

    def test_version_variants(self):
        for variant in ["version", "版本号", "ver", "v"]:
            assert _normalize_column_name(variant) == "version"

    def test_license_variants(self):
        for variant in ["license", "许可证", "spdx_license", "licence"]:
            assert _normalize_column_name(variant) == "license"

    def test_unknown_variant(self):
        assert _normalize_column_name("foo_bar_baz") is None
        assert _normalize_column_name("") is None
        assert _normalize_column_name(" ") is None


# ---------------------------------------------------------------------------
# 测试：哈希构建
# ---------------------------------------------------------------------------

class TestBuildHashMap:
    def test_sha256_with_prefix(self):
        result = _build_hash_map("SHA-256:abc123def456")
        assert result.get("SHA-256") == "abc123def456"

    def test_multiple_hashes(self):
        result = _build_hash_map("SHA-256:abc123,MD5:def456")
        assert "SHA-256" in result
        assert "MD5" in result

    def test_plain_hex(self):
        result = _build_hash_map("a" * 64)
        assert result.get("SHA-256") == "a" * 64

    def test_empty(self):
        result = _build_hash_map("")
        assert result == {}


# ---------------------------------------------------------------------------
# 测试：空行判断
# ---------------------------------------------------------------------------

class TestIsEmptyRow:
    def test_all_none(self):
        assert _is_empty_row([None, None, None]) is True

    def test_all_empty_strings(self):
        assert _is_empty_row(["", " ", ""]) is True

    def test_has_value(self):
        assert _is_empty_row(["name", None, ""]) is False


# ---------------------------------------------------------------------------
# 测试：正常解析
# ---------------------------------------------------------------------------

class TestParseExcel:
    @pytest.fixture
    def temp_dir(self, tmp_path):
        return tmp_path

    def test_basic_parse(self, temp_dir):
        file_path = str(temp_dir / "basic.xlsx")
        create_excel_file(
            data=[
                {"name": "example-component-a", "version": "1.0.0", "license": "Apache-2.0"},
                {"name": "example-component-b", "version": "2.1.0", "license": "MIT"},
            ],
            headers=["name", "version", "license"],
            file_path=file_path,
        )

        result = parse_excel(file_path)

        assert result.format == "excel"
        assert result.validation_report.valid is True
        assert len(result.document.components) == 2
        assert result.document.components[0].name == "example-component-a"
        assert result.document.components[0].version == "1.0.0"
        assert result.document.components[0].license == "Apache-2.0"

    def test_column_variants(self, temp_dir):
        """列名变体识别"""
        file_path = str(temp_dir / "variants.xlsx")
        create_excel_file(
            data=[
                {"组件名称": "test-comp", "版本号": "1.0.0", "许可协议": "Apache-2.0"},
            ],
            headers=["组件名称", "版本号", "许可协议"],
            file_path=file_path,
        )

        result = parse_excel(file_path)

        assert result.format == "excel"
        assert len(result.document.components) == 1
        assert result.document.components[0].name == "test-comp"
        assert result.document.components[0].version == "1.0.0"

    def test_partial_empty_fields(self, temp_dir):
        """部分字段缺失"""
        file_path = str(temp_dir / "partial.xlsx")
        create_excel_file(
            data=[
                {"name": "component-no-version", "version": "", "license": ""},
                {"name": "", "version": "1.0.0", "license": "MIT"},
                {"name": "full-component", "version": "2.0.0", "license": "Apache-2.0"},
            ],
            headers=["name", "version", "license"],
            file_path=file_path,
        )

        result = parse_excel(file_path)

        # 第一行（无version）和第三行（完整）应被包含；第二行（name为空）应被跳过
        assert len(result.document.components) == 2
        names = {c.name for c in result.document.components}
        assert "component-no-version" in names
        assert "full-component" in names

    def test_validation_report_reflects_missing(self, temp_dir):
        """校验报告反映字段缺失"""
        file_path = str(temp_dir / "missing.xlsx")
        create_excel_file(
            data=[
                {"name": "some-component", "version": "", "license": ""},
            ],
            headers=["name", "version", "license"],
            file_path=file_path,
        )

        result = parse_excel(file_path)

        report = result.validation_report
        assert report.valid is True  # name列存在，所以有效
        assert report.total_rows == 1
        assert report.parsed_rows == 1  # some-component 有 name

    def test_vendor_column_recognized(self, temp_dir):
        """vendor列识别"""
        file_path = str(temp_dir / "vendor.xlsx")
        create_excel_file(
            data=[
                {"name": "vendor-comp", "version": "1.0.0", "vendor": "某供应商"},
            ],
            headers=["name", "version", "vendor"],
            file_path=file_path,
        )

        result = parse_excel(file_path)
        assert len(result.document.components) == 1
        # vendor 不影响组件解析，name/version 正确即可

    def test_description_column(self, temp_dir):
        """description列识别"""
        file_path = str(temp_dir / "desc.xlsx")
        create_excel_file(
            data=[
                {"name": "desc-comp", "version": "1.0.0", "description": "测试描述"},
            ],
            headers=["name", "version", "description"],
            file_path=file_path,
        )

        result = parse_excel(file_path)
        assert len(result.document.components) == 1
        assert result.document.components[0].description == "测试描述"

    def test_hash_column(self, temp_dir):
        """hash列解析"""
        file_path = str(temp_dir / "hash.xlsx")
        create_excel_file(
            data=[
                {"name": "hash-comp", "version": "1.0.0", "hash": "SHA-256:abc123def456"},
            ],
            headers=["name", "version", "hash"],
            file_path=file_path,
        )

        result = parse_excel(file_path)
        assert len(result.document.components) == 1
        # hashes 是 list[HashEntrySchema]，每个元素有 alg 和 content 字段
        hashes = result.document.components[0].hashes
        assert isinstance(hashes, list)
        assert len(hashes) == 1
        assert hashes[0].alg == "SHA-256"
        assert hashes[0].content == "abc123def456"

    def test_empty_file(self, temp_dir):
        """空文件（只有表头）"""
        file_path = str(temp_dir / "empty.xlsx")
        create_excel_file(data=[], headers=["name", "version"], file_path=file_path)

        result = parse_excel(file_path)
        assert result.format == "excel"
        assert len(result.document.components) == 0

    def test_merged_header_cells(self, temp_dir):
        """合并表头单元格处理：当第一行完全合并时，列名无法识别，解析0个组件"""
        file_path = str(temp_dir / "merged.xlsx")
        create_excel_all_merged_header(file_path)

        result = parse_excel(file_path)
        # 第一行全合并，无有效列名，data row直接作为空行处理（无标准列名映射）
        assert result.validation_report.valid is False
        assert result.validation_report.parsed_rows == 0

    def test_component_deduplication(self, temp_dir):
        """组件去重（相同 name+version）"""
        file_path = str(temp_dir / "dup.xlsx")
        create_excel_file(
            data=[
                {"name": "same-comp", "version": "1.0.0", "license": "Apache-2.0"},
                {"name": "same-comp", "version": "1.0.0", "license": "MIT"},
                {"name": "same-comp", "version": "2.0.0", "license": "Apache-2.0"},
            ],
            headers=["name", "version", "license"],
            file_path=file_path,
        )

        result = parse_excel(file_path)
        # 去重后应保留2条（1.0.0和2.0.0）
        names = [c.name for c in result.document.components]
        versions = [c.version for c in result.document.components]
        assert len(result.document.components) == 2
        assert "2.0.0" in versions


# ---------------------------------------------------------------------------
# 测试：字段缺失报告
# ---------------------------------------------------------------------------

class TestFieldMissingReport:
    @pytest.fixture
    def temp_dir(self, tmp_path):
        return tmp_path

    def test_field_missing_report(self, temp_dir):
        file_path = str(temp_dir / "report.xlsx")
        create_excel_file(
            data=[
                {"name": "comp-a", "version": "", "license": ""},
            ],
            headers=["name", "version", "license"],
            file_path=file_path,
        )

        result = parse_excel(file_path)
        report = get_field_missing_report(result)

        assert "components" in report
        assert len(report["components"]) == 1
        assert report["components"][0]["name"] == "comp-a"
        assert "version" in report["components"][0]["missing_fields"]
        assert "license" in report["components"][0]["missing_fields"]


# ---------------------------------------------------------------------------
# 测试：ParseResult.to_dict()
# ---------------------------------------------------------------------------

class TestParseResultSerialization:
    @pytest.fixture
    def temp_dir(self, tmp_path):
        return tmp_path

    def test_to_dict(self, temp_dir):
        file_path = str(temp_dir / "serialize.xlsx")
        create_excel_file(
            data=[{"name": "test-comp", "version": "1.0.0"}],
            headers=["name", "version"],
            file_path=file_path,
        )

        result = parse_excel(file_path)
        d = result.to_dict()

        assert "document" in d
        assert d["format"] == "excel"
        assert "validation_report" in d
        assert d["validation_report"]["valid"] is True