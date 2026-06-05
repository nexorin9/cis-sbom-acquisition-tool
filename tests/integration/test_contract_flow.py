"""
端到端集成测试：合同生成流程

测试完整合同生成流程：
- CLI 调用：python -m src.cli contract generate-contract
- Word 文件生成与内容验证
- API 路径：POST /api/v1/contract/generate
"""

import os
import tempfile
import pytest
from typer.testing import CliRunner
from fastapi.testclient import TestClient
from docx import Document

from src.cli import cli
from src.main import create_app


runner = CliRunner(mix_stderr=False)


@pytest.fixture
def client():
    app = create_app()
    return TestClient(app)


# 测试用 API Key（与 .env.example 中的 API_KEY_PLACEHOLDER 一致）
TEST_API_KEY = "change-me-in-production"


@pytest.fixture
def authenticated_client():
    """返回已认证的 TestClient（带 API Key）"""
    app = create_app()
    client = TestClient(app)
    client.headers["X-API-Key"] = TEST_API_KEY
    return client


class TestContractCLIFlow:
    """CLI 合同生成流程测试"""

    def test_generate_contract_cli_creates_file(self):
        """验证 CLI 生成合同文件且文件非空"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "test_contract.docx")
            result = runner.invoke(
                cli,
                [
                    "contract",
                    "generate-contract",
                    "--vendor",
                    "测试厂商",
                    "--system",
                    "手麻系统",
                    "--type",
                    "手麻",
                    "--output",
                    output_path,
                ],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}\nstdout: {result.stdout}"
            assert os.path.exists(output_path), f"Output file not found: {output_path}"
            assert os.path.getsize(output_path) > 0, "Output file is empty"

    def test_generate_contract_cli_contains_vendor_name(self):
        """验证生成的合同包含厂商名称"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "test_contract.docx")
            result = runner.invoke(
                cli,
                [
                    "contract",
                    "generate-contract",
                    "--vendor",
                    "北京某科技有限公司",
                    "--system",
                    "手麻系统",
                    "--type",
                    "手麻",
                    "--output",
                    output_path,
                ],
            )
            assert result.exit_code == 0
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            assert "北京某科技有限公司" in full_text

    def test_generate_contract_cli_contains_sbom_clause(self):
        """验证生成的合同包含 SBOM 条款"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "test_contract.docx")
            result = runner.invoke(
                cli,
                [
                    "contract",
                    "generate-contract",
                    "--vendor",
                    "测试供应商",
                    "--system",
                    "HIS系统",
                    "--type",
                    "his",
                    "--output",
                    output_path,
                ],
            )
            assert result.exit_code == 0
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            # 验证包含 CISA SBOM 条款相关内容
            assert "CISA" in full_text or "SBOM" in full_text
            # 验证包含交付格式要求
            assert "CycloneDX" in full_text or "SPDX" in full_text

    def test_generate_contract_cli_contains_fill_guide(self):
        """验证生成的合同包含填写指南"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "test_contract.docx")
            result = runner.invoke(
                cli,
                [
                    "contract",
                    "generate-contract",
                    "--vendor",
                    "测试厂商",
                    "--system",
                    "电子病历系统",
                    "--type",
                    "emr",
                    "--output",
                    output_path,
                ],
            )
            assert result.exit_code == 0
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            # 验证包含填写指南章节
            assert "SBOM 填写指南" in full_text
            # 验证包含格式说明
            assert "CycloneDX" in full_text or "Excel" in full_text

    def test_generate_contract_cli_with_compliance_level(self):
        """验证 CLI 支持合规等级参数"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "test_contract.docx")
            result = runner.invoke(
                cli,
                [
                    "contract",
                    "generate-contract",
                    "--vendor",
                    "测试厂商",
                    "--system",
                    "ICU系统",
                    "--type",
                    "icu",
                    "--compliance",
                    "A",
                    "--output",
                    output_path,
                ],
            )
            assert result.exit_code == 0
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            # A 级对应 7 天整改期限
            assert "7 个自然日内" in full_text

    def test_generate_contract_cli_with_delivery_date(self):
        """验证 CLI 支持交付日期参数"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "test_contract.docx")
            result = runner.invoke(
                cli,
                [
                    "contract",
                    "generate-contract",
                    "--vendor",
                    "测试厂商",
                    "--system",
                    "手麻系统",
                    "--type",
                    "手麻",
                    "--delivery",
                    "2025-12-31",
                    "--output",
                    output_path,
                ],
            )
            assert result.exit_code == 0
            doc = Document(output_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            assert "2025-12-31" in full_text


class TestContractAPIFlow:
    """API 合同生成流程测试"""

    def test_generate_contract_api_returns_file(self, authenticated_client):
        """验证 POST /api/v1/contract/generate 返回 Word 文件"""
        response = authenticated_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "测试厂商",
                "system_name": "手麻系统",
                "system_type": "手麻",
            },
        )
        assert response.status_code == 200
        assert (
            response.headers["content-type"]
            == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        )
        # 验证文件大小 > 0
        assert len(response.content) > 0

    def test_generate_contract_api_contains_vendor_name(self, authenticated_client):
        """验证 API 返回的合同包含厂商名称"""
        response = authenticated_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "上海某医疗科技公司",
                "system_name": "电子病历系统",
                "system_type": "emr",
            },
        )
        assert response.status_code == 200
        # 保存到临时文件验证内容
        with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as f:
            f.write(response.content)
            temp_path = f.name
        try:
            doc = Document(temp_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            assert "上海某医疗科技公司" in full_text
        finally:
            os.unlink(temp_path)

    def test_generate_contract_api_contains_sbom_clause(self, authenticated_client):
        """验证 API 返回的合同包含 SBOM 条款和填写指南"""
        response = authenticated_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "测试供应商",
                "system_name": "HIS系统",
                "system_type": "his",
            },
        )
        assert response.status_code == 200
        with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as f:
            f.write(response.content)
            temp_path = f.name
        try:
            doc = Document(temp_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            assert "SBOM" in full_text
            assert "CycloneDX" in full_text or "SPDX" in full_text
        finally:
            os.unlink(temp_path)

    def test_generate_contract_api_with_compliance_level(self, authenticated_client):
        """验证 API 支持合规等级参数"""
        response = authenticated_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "测试厂商",
                "system_name": "ICU系统",
                "system_type": "icu",
                "compliance_level": "A",
            },
        )
        assert response.status_code == 200
        with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as f:
            f.write(response.content)
            temp_path = f.name
        try:
            doc = Document(temp_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            assert "7 个自然日内" in full_text
        finally:
            os.unlink(temp_path)

    def test_generate_contract_api_with_delivery_date(self, authenticated_client):
        """验证 API 支持交付日期参数"""
        response = authenticated_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "测试厂商",
                "system_name": "手麻系统",
                "system_type": "手麻",
                "delivery_date": "2025-06-30",
            },
        )
        assert response.status_code == 200
        with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as f:
            f.write(response.content)
            temp_path = f.name
        try:
            doc = Document(temp_path)
            full_text = "\n".join([p.text for p in doc.paragraphs])
            assert "2025-06-30" in full_text
        finally:
            os.unlink(temp_path)

    def test_generate_contract_api_missing_vendor_name(self, authenticated_client):
        """验证 API 缺少 vendor_name 时返回 422 或 400"""
        response = authenticated_client.post(
            "/api/v1/contract/generate",
            params={
                "system_name": "手麻系统",
                "system_type": "手麻",
            },
        )
        assert response.status_code in (400, 422)

    def test_generate_contract_api_invalid_compliance_level(self, authenticated_client):
        """验证 API 无效合规等级返回 400"""
        response = authenticated_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "测试厂商",
                "system_name": "手麻系统",
                "system_type": "手麻",
                "compliance_level": "X",  # 无效值
            },
        )
        assert response.status_code == 400

    def test_generate_contract_api_invalid_delivery_date_format(self, authenticated_client):
        """验证 API 无效交付日期格式返回 400"""
        response = authenticated_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "测试厂商",
                "system_name": "手麻系统",
                "system_type": "手麻",
                "delivery_date": "2025/06/30",  # 错误格式
            },
        )
        assert response.status_code == 400