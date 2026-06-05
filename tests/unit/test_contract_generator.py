"""
M1 合同生成器单元测试

测试 Word 文档渲染功能是否包含所有必填段落。
"""

import os
import tempfile
import pytest
from docx import Document

from src.modules.m1_contract.template_builder import (
    ContractTemplate,
    render_contract,
    compliance_level_map,
    _format_system_type,
    TOOL_VERSION,
)


class TestContractTemplate:
    """测试 ContractTemplate 数据模型"""

    def test_contract_template_creation(self):
        ct = ContractTemplate(
            vendor_name="测试厂商",
            system_name="手麻系统",
            system_type="手麻",
            delivery_date="2025-01-15",
            compliance_level="B",
        )
        assert ct.vendor_name == "测试厂商"
        assert ct.system_name == "手麻系统"
        assert ct.system_type == "手麻"
        assert ct.delivery_date == "2025-01-15"
        assert ct.compliance_level == "B"

    def test_contract_template_default_delivery_date(self):
        ct = ContractTemplate(
            vendor_name="测试厂商",
            system_name="HIS系统",
            system_type="his",
        )
        # 交付日期应在未来30天左右
        assert ct.delivery_date is not None
        assert len(ct.delivery_date) == 10  # YYYY-MM-DD

    def test_contract_template_to_dict(self):
        ct = ContractTemplate(
            vendor_name="某医院供应商",
            system_name="ICU监护系统",
            system_type="icu",
            delivery_date="2025-03-01",
            compliance_level="A",
        )
        d = ct.to_dict()
        assert d["vendor_name"] == "某医院供应商"
        assert d["system_name"] == "ICU监护系统"
        assert d["system_type"] == "icu"
        assert d["delivery_date"] == "2025-03-01"
        assert d["compliance_level"] == "A"


class TestRenderContract:
    """测试 render_contract 函数"""

    def test_render_contract_creates_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract.docx")
            result = render_contract(
                vendor_name="测试供应商",
                system_name="手术麻醉系统",
                system_type="手麻",
                output_path=output_path,
                delivery_date="2025-12-31",
                compliance_level="B",
            )
            assert os.path.exists(result)
            assert result.endswith(".docx")

    def test_render_contract_contains_vendor_name(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract.docx")
            render_contract(
                vendor_name="北京某科技有限公司",
                system_name="电子病历系统",
                system_type="emr",
                output_path=output_path,
            )
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            assert "北京某科技有限公司" in full_text

    def test_render_contract_contains_system_name(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract.docx")
            render_contract(
                vendor_name="测试厂商",
                system_name="重症监护系统",
                system_type="icu",
                output_path=output_path,
            )
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            assert "重症监护系统" in full_text

    def test_render_contract_contains_required_sections(self):
        """验证所有必填段落都存在于生成的文档中"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract.docx")
            render_contract(
                vendor_name="测试供应商",
                system_name="手麻系统",
                system_type="手麻",
                output_path=output_path,
            )
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])

            required_sections = [
                "SBOM 交付要求合同附件",
                "CISA SBOM 条款摘要",
                "交付物清单",
                "SBOM 填写指南",
                "违约责任",
                "签署确认",
            ]
            for section in required_sections:
                assert section in full_text, f"Missing section: {section}"

    def test_render_contract_contains_sbom_formats(self):
        """验证三种 SBOM 格式说明都在文档中"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract.docx")
            render_contract(
                vendor_name="测试厂商",
                system_name="HIS",
                system_type="his",
                output_path=output_path,
            )
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])

            # 至少包含格式说明关键词
            assert "CycloneDX" in full_text
            assert "SPDX" in full_text
            assert "Excel" in full_text

    def test_render_contract_contains_tool_metadata(self):
        """验证文档包含生成时间戳和工具版本"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract.docx")
            render_contract(
                vendor_name="测试厂商",
                system_name="输血系统",
                system_type="输血",
                output_path=output_path,
            )
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])

            assert f"cis-sbom-acquisition-tool v{TOOL_VERSION}" in full_text

    def test_render_contract_delivery_date_in_document(self):
        """验证交付日期出现在文档中"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract.docx")
            render_contract(
                vendor_name="测试厂商",
                system_name="LIS系统",
                system_type="lis",
                output_path=output_path,
                delivery_date="2025-06-30",
            )
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            assert "2025-06-30" in full_text

    def test_render_contract_compliance_level_a(self):
        """验证 A 级合规对应 7 天整改期限"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract.docx")
            render_contract(
                vendor_name="测试厂商",
                system_name="手麻",
                system_type="手麻",
                output_path=output_path,
                compliance_level="A",
            )
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            assert "7 个自然日内" in full_text

    def test_render_contract_compliance_level_c(self):
        """验证 C 级合规对应 30 天整改期限"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract.docx")
            render_contract(
                vendor_name="测试厂商",
                system_name="手麻",
                system_type="手麻",
                output_path=output_path,
                compliance_level="C",
            )
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            assert "30 个自然日内" in full_text

    def test_render_contract_has_headings(self):
        """验证文档包含标题结构"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract.docx")
            render_contract(
                vendor_name="测试厂商",
                system_name="HIS",
                system_type="his",
                output_path=output_path,
            )
            doc = Document(output_path)
            # 检查是否有 Heading 1 标题
            headings = [p for p in doc.paragraphs if p.style.name.startswith("Heading")]
            assert len(headings) >= 5  # 至少5个章节标题


class TestHelperFunctions:
    """测试辅助函数"""

    def test_compliance_level_map_a(self):
        assert compliance_level_map("A") == 7

    def test_compliance_level_map_b(self):
        assert compliance_level_map("B") == 14

    def test_compliance_level_map_c(self):
        assert compliance_level_map("C") == 30

    def test_compliance_level_map_unknown(self):
        assert compliance_level_map("X") == 14  # 默认 B 级

    def test_format_system_type_his(self):
        assert _format_system_type("his") == "医院信息系统（HIS）"

    def test_format_system_type_emr(self):
        assert _format_system_type("emr") == "电子病历系统（EMR）"

    def test_format_system_type_unknown(self):
        assert _format_system_type("custom") == "custom"