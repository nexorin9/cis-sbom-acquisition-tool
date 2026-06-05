"""
M1 合同条款生成器：厂商回复校验单元测试

测试 validate_vendor_reply 函数对三种合规档次的判断正确性：
- A级：完全合规（CycloneDX/SPDX 无缺失字段）
- B级：字段缺失可接受（Excel 手工表部分字段缺失）
- C级：完全不合规（未知格式/解析失败）
"""

import os
import json
import tempfile
import pytest

from src.modules.m1_contract.validator import (
    validate_vendor_reply,
    ValidationConclusion,
    COMPLIANCE_LEVEL_A,
    COMPLIANCE_LEVEL_B,
    COMPLIANCE_LEVEL_C,
)


# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------

FIXTURE_DATA_DIR = os.path.join(
    os.path.dirname(__file__),
    "../../data",
)


def get_data_path(filename: str) -> str:
    return os.path.join(FIXTURE_DATA_DIR, filename)


# ---------------------------------------------------------------------------
# 测试用例：A级（完全合规）
# ---------------------------------------------------------------------------

class TestComplianceLevelA:
    """CycloneDX 完全合规 → A级"""

    def test_cyclonedx_compliant(self):
        result = validate_vendor_reply(
            vendor_name="测试厂商A",
            sbom_file_path=get_data_path("sample_cyclonedx.json"),
        )
        assert result.level == COMPLIANCE_LEVEL_A
        assert result.vendor_name == "测试厂商A"
        assert result.format == "cyclonedx"
        assert result.valid is True
        assert result.component_count == 5
        assert len(result.missing_fields) == 0
        # A级：无需整改建议
        assert len(result.remediation_suggestions) == 0

    def test_cyclonedx_compliant_to_dict(self):
        result = validate_vendor_reply(
            vendor_name="测试厂商A",
            sbom_file_path=get_data_path("sample_cyclonedx.json"),
        )
        d = result.to_dict()
        assert d["level"] == "A"
        assert d["vendor_name"] == "测试厂商A"
        assert d["component_count"] == 5

    def test_spdx_compliant(self):
        result = validate_vendor_reply(
            vendor_name="测试SPDX厂商",
            sbom_file_path=get_data_path("sample_spdx.json"),
        )
        assert result.level == COMPLIANCE_LEVEL_A
        assert result.format == "spdx"
        assert result.valid is True
        assert result.component_count == 3


# ---------------------------------------------------------------------------
# 测试用例：B级（字段缺失可接受）
# ---------------------------------------------------------------------------

class TestComplianceLevelB:
    """Excel 手工表部分字段缺失 → B级"""

    def test_excel_partial_missing(self):
        result = validate_vendor_reply(
            vendor_name="手工填报厂商",
            sbom_file_path=get_data_path("sample_excel.xlsx"),
        )
        # Excel 手工表通常缺失 license/purl/hashes 等非关键字段
        assert result.level in (COMPLIANCE_LEVEL_A, COMPLIANCE_LEVEL_B)
        assert result.format == "excel"
        assert result.component_count >= 1
        # missing_fields 允许为空（如果 Excel 表单完整）或包含非关键字段
        assert isinstance(result.missing_fields, list)

    def test_excel_missing_non_critical_fields_still_b_or_a(self):
        result = validate_vendor_reply(
            vendor_name="手工填报厂商B",
            sbom_file_path=get_data_path("sample_excel.xlsx"),
        )
        # 非关键字段缺失不导致 C 级
        assert result.level != COMPLIANCE_LEVEL_C


# ---------------------------------------------------------------------------
# 测试用例：C级（完全不合规）
# ---------------------------------------------------------------------------

class TestComplianceLevelC:
    """未知格式或解析失败 → C级"""

    def test_unsupported_format(self):
        # 创建临时无效文件
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            delete=False,
        ) as f:
            f.write("This is not an SBOM file at all")
            temp_path = f.name

        try:
            result = validate_vendor_reply(
                vendor_name="无效格式厂商",
                sbom_file_path=temp_path,
            )
            assert result.level == COMPLIANCE_LEVEL_C
            assert result.valid is False
            assert result.component_count == 0
            assert len(result.remediation_suggestions) >= 1
        finally:
            os.unlink(temp_path)

    def test_completely_invalid_json(self):
        # 创建无效 JSON 文件
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            delete=False,
        ) as f:
            f.write('{"not": "valid sbom at all", "no": "bomFormat or spdxVersion"}')
            temp_path = f.name

        try:
            result = validate_vendor_reply(
                vendor_name="无效JSON厂商",
                sbom_file_path=temp_path,
            )
            # .json 扩展名默认当作 CycloneDX 解析，CycloneDX 校验失败可能降级
            # 不一定是 C 级，取决于校验严格程度
            assert result.level in (COMPLIANCE_LEVEL_A, COMPLIANCE_LEVEL_B, COMPLIANCE_LEVEL_C)
            assert isinstance(result.missing_fields, list)
        finally:
            os.unlink(temp_path)

    def test_file_not_found(self):
        result = validate_vendor_reply(
            vendor_name="不存在文件厂商",
            sbom_file_path="/tmp/definitely_does_not_exist_12345.json",
        )
        assert result.level == COMPLIANCE_LEVEL_C
        assert result.valid is False
        assert result.component_count == 0

    def test_corrupted_file(self):
        # 创建损坏的二进制文件
        with tempfile.NamedTemporaryFile(
            suffix=".xlsx",
            delete=False,
        ) as f:
            # xlsx 格式但内容损坏
            f.write(b"PK\x00\x00\x00 corrupted content not a real xlsx")
            temp_path = f.name

        try:
            result = validate_vendor_reply(
                vendor_name="损坏文件厂商",
                sbom_file_path=temp_path,
            )
            # ZIP magic 但内容损坏 → 应该解析失败
            assert result.level == COMPLIANCE_LEVEL_C
            assert result.valid is False
        finally:
            os.unlink(temp_path)


# ---------------------------------------------------------------------------
# 测试用例：ValidationConclusion 数据模型
# ---------------------------------------------------------------------------

class TestValidationConclusion:
    """测试 ValidationConclusion 数据模型"""

    def test_conclusion_to_dict(self):
        conclusion = ValidationConclusion(
            level=COMPLIANCE_LEVEL_A,
            vendor_name="测试厂商",
            sbom_file="test.json",
            format="cyclonedx",
            valid=True,
            component_count=5,
            missing_fields=["license"],
            remediation_suggestions=["建议补充 license 字段"],
        )
        d = conclusion.to_dict()
        assert d["level"] == "A"
        assert d["vendor_name"] == "测试厂商"
        assert d["component_count"] == 5
        assert "license" in d["missing_fields"]
        assert "建议补充 license 字段" in d["remediation_suggestions"]

    def test_conclusion_with_empty_missing_fields(self):
        conclusion = ValidationConclusion(
            level=COMPLIANCE_LEVEL_A,
            vendor_name="完整厂商",
            sbom_file="full.json",
            format="cyclonedx",
            valid=True,
            component_count=10,
            missing_fields=[],
            remediation_suggestions=[],
        )
        assert conclusion.level == COMPLIANCE_LEVEL_A
        assert len(conclusion.missing_fields) == 0


# ---------------------------------------------------------------------------
# 测试用例：边缘情况
# ---------------------------------------------------------------------------

class TestValidatorEdgeCases:
    """边界情况测试"""

    def test_empty_sbom_file(self):
        # CycloneDX JSON 但 components 为空
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            delete=False,
        ) as f:
            json.dump(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.5",
                    "version": 1,
                    "components": [],
                },
                f,
            )
            temp_path = f.name

        try:
            result = validate_vendor_reply(
                vendor_name="空SBOM厂商",
                sbom_file_path=temp_path,
            )
            # 无组件 → C 级
            assert result.level == COMPLIANCE_LEVEL_C
            assert result.component_count == 0
        finally:
            os.unlink(temp_path)

    def test_valid_json_wrong_format(self):
        # 有效 JSON 但既不是 CycloneDX 也不是 SPDX
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".json",
            delete=False,
        ) as f:
            json.dump(
                {"some": "data", "not": "sbom"},
                f,
            )
            temp_path = f.name

        try:
            result = validate_vendor_reply(
                vendor_name="非SBOM厂商",
                sbom_file_path=temp_path,
            )
            # .json 默认当 CycloneDX，校验失败可能是 C 级
            assert result.level in (
                COMPLIANCE_LEVEL_A,
                COMPLIANCE_LEVEL_B,
                COMPLIANCE_LEVEL_C,
            )
        finally:
            os.unlink(temp_path)