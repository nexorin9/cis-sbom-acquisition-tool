"""
端到端集成测试：SBOM 解析流程

测试完整 SBOM 解析流程：
- CLI 调用：python -m src.cli sbom parse-sbom
- 三种格式文件 → 解析 → 统一 JSON 输出 → 校验报告
- API 路径：POST /api/v1/sbom/parse 三种格式
"""

import json
import os
import tempfile
import pytest
from typer.testing import CliRunner
from fastapi.testclient import TestClient

from src.cli import cli
from src.main import create_app


runner = CliRunner(mix_stderr=False)

# 测试用 API Key（与 .env.example 中的 API_KEY_PLACEHOLDER 一致）
TEST_API_KEY = "change-me-in-production"

# 获取测试数据文件路径
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
SAMPLE_CYCLONEDX = os.path.join(DATA_DIR, "sample_cyclonedx.json")
SAMPLE_SPDX = os.path.join(DATA_DIR, "sample_spdx.json")
SAMPLE_EXCEL = os.path.join(DATA_DIR, "sample_excel.xlsx")


@pytest.fixture
def client():
    app = create_app()
    return TestClient(app)


@pytest.fixture
def authenticated_client():
    """返回已认证的 TestClient（带 API Key）"""
    app = create_app()
    client = TestClient(app)
    client.headers["X-API-Key"] = TEST_API_KEY
    return client


class TestSBOMCLIFlow:
    """CLI SBOM 解析流程测试"""

    def test_parse_cyclonedx_cli(self):
        """验证 CLI 解析 CycloneDX JSON 文件"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "result.json")
            result = runner.invoke(
                cli,
                [
                    "sbom",
                    "parse-sbom",
                    "--input",
                    SAMPLE_CYCLONEDX,
                    "--output",
                    output_path,
                ],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}\nstdout: {result.stdout}"
            assert os.path.exists(output_path), f"Output file not found: {output_path}"
            with open(output_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            # 验证文档结构
            assert "document" in data
            assert "format" in data
            assert "validation_report" in data
            assert data["format"] == "cyclonedx"
            # 验证组件数量
            components = data["document"].get("components", [])
            assert len(components) >= 3, f"Expected >= 3 components, got {len(components)}"

    def test_parse_spdx_cli(self):
        """验证 CLI 解析 SPDX JSON 文件"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "result.json")
            result = runner.invoke(
                cli,
                [
                    "sbom",
                    "parse-sbom",
                    "--input",
                    SAMPLE_SPDX,
                    "--output",
                    output_path,
                ],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}\nstdout: {result.stdout}"
            assert os.path.exists(output_path), f"Output file not found: {output_path}"
            with open(output_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            assert "document" in data
            assert "format" in data
            assert "validation_report" in data
            assert data["format"] == "spdx"
            components = data["document"].get("components", [])
            assert len(components) >= 3, f"Expected >= 3 components, got {len(components)}"

    def test_parse_excel_cli(self):
        """验证 CLI 解析 Excel 文件"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "result.json")
            result = runner.invoke(
                cli,
                [
                    "sbom",
                    "parse-sbom",
                    "--input",
                    SAMPLE_EXCEL,
                    "--output",
                    output_path,
                ],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}\nstdout: {result.stdout}"
            assert os.path.exists(output_path), f"Output file not found: {output_path}"
            with open(output_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            assert "document" in data
            assert "format" in data
            assert "validation_report" in data
            assert data["format"] == "excel"
            # Excel 格式组件数量可能较少
            components = data["document"].get("components", [])
            assert len(components) >= 1, f"Expected >= 1 component, got {len(components)}"

    def test_parse_cyclonedx_cli_verbose(self):
        """验证 CLI --verbose 输出详细信息"""
        result = runner.invoke(
            cli,
            [
                "sbom",
                "parse-sbom",
                "--input",
                SAMPLE_CYCLONEDX,
                "--verbose",
            ],
        )
        assert result.exit_code == 0
        # verbose 模式输出格式、组件数、校验结果（输出到 stdout when mix_stderr=False）
        assert "cyclonedx" in result.stdout or "组件" in result.stdout

    def test_parse_cyclonedx_cli_stdout_json(self):
        """验证 CLI 默认输出 JSON 到 stdout"""
        result = runner.invoke(
            cli,
            [
                "sbom",
                "parse-sbom",
                "--input",
                SAMPLE_CYCLONEDX,
            ],
        )
        assert result.exit_code == 0
        # stdout应该是有效 JSON
        output = result.stdout.strip()
        data = json.loads(output)
        assert "document" in data
        assert "format" in data
        assert data["format"] == "cyclonedx"

    def test_parse_nonexistent_file(self):
        """验证 CLI 文件不存在时返回错误"""
        result = runner.invoke(
            cli,
            [
                "sbom",
                "parse-sbom",
                "--input",
                "/nonexistent/path/file.json",
            ],
        )
        assert result.exit_code != 0
        assert "不存在" in result.stderr or "not found" in result.stderr.lower()


class TestSBOMAPIFlow:
    """API SBOM 解析流程测试"""

    def test_parse_cyclonedx_api_json_body(self, authenticated_client):
        """验证 API 使用 JSON body 解析 CycloneDX"""
        with open(SAMPLE_CYCLONEDX, "r", encoding="utf-8") as f:
            sbom_data = json.load(f)
        response = authenticated_client.post(
            "/api/v1/sbom/parse",
            json=sbom_data,
        )
        assert response.status_code == 200, f"status: {response.status_code}, detail: {response.json()}"
        data = response.json()
        assert "document" in data
        assert "format" in data
        assert "validation_report" in data
        assert data["format"] == "cyclonedx"
        components = data["document"].get("components", [])
        assert len(components) >= 3

    def test_parse_spdx_api_json_body(self, authenticated_client):
        """验证 API 使用 JSON body 解析 SPDX"""
        with open(SAMPLE_SPDX, "r", encoding="utf-8") as f:
            sbom_data = json.load(f)
        response = authenticated_client.post(
            "/api/v1/sbom/parse",
            json=sbom_data,
        )
        assert response.status_code == 200, f"status: {response.status_code}, detail: {response.json()}"
        data = response.json()
        assert "document" in data
        assert "format" in data
        assert "validation_report" in data
        assert data["format"] == "spdx"
        components = data["document"].get("components", [])
        assert len(components) >= 3

    def test_parse_excel_api_file_upload(self, authenticated_client):
        """验证 API 文件上传解析 Excel"""
        with open(SAMPLE_EXCEL, "rb") as f:
            files = {"file": ("sample_excel.xlsx", f, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")}
            response = authenticated_client.post(
                "/api/v1/sbom/parse",
                files=files,
            )
        assert response.status_code == 200, f"status: {response.status_code}, detail: {response.json()}"
        data = response.json()
        assert "document" in data
        assert "format" in data
        assert data["format"] == "excel"
        components = data["document"].get("components", [])
        assert len(components) >= 1

    def test_parse_cyclonedx_api_file_upload(self, authenticated_client):
        """验证 API 文件上传解析 CycloneDX"""
        with open(SAMPLE_CYCLONEDX, "rb") as f:
            files = {"file": ("sample_cyclonedx.json", f, "application/json")}
            response = authenticated_client.post(
                "/api/v1/sbom/parse",
                files=files,
            )
        assert response.status_code == 200, f"status: {response.status_code}, detail: {response.json()}"
        data = response.json()
        assert "document" in data
        assert "format" in data
        assert data["format"] == "cyclonedx"
        components = data["document"].get("components", [])
        assert len(components) >= 3

    def test_parse_excel_api_json_body(self, authenticated_client):
        """验证 API 使用 JSON body 解析 Excel（通过 json_body 表单字段）"""
        with open(SAMPLE_EXCEL, "rb") as f:
            excel_content = f.read()
        # Excel 不能通过 JSON body 解析（需要文件路径）
        # API 会尝试将其作为 JSON 解析，但因为缺少 bomFormat/spdxVersion 字段
        # 路由器会默认当作 CycloneDX，返回 valid: False
        files = {
            "json_body": (None, json.dumps({"content": "placeholder"}), "application/json"),
        }
        response = authenticated_client.post(
            "/api/v1/sbom/parse",
            files=files,
        )
        # API 返回 200，但 validation_report.valid = False（因为不是有效的 CycloneDX）
        assert response.status_code == 200
        data = response.json()
        assert data["validation_report"]["valid"] is False

    def test_parse_unknown_format(self, authenticated_client):
        """验证 API 处理未知格式时返回 valid: False"""
        response = authenticated_client.post(
            "/api/v1/sbom/parse",
            json={"random": "data"},
        )
        # API 返回 200，但 validation_report.valid = False（默认当作 CycloneDX 但校验失败）
        assert response.status_code == 200
        data = response.json()
        assert data["validation_report"]["valid"] is False


class TestSBOMValidationReport:
    """校验报告完整性测试"""

    def test_cyclonedx_validation_report_fields(self):
        """验证 CycloneDX 校验报告包含所有必填字段"""
        from src.modules.m2_parser.router import parse_sbom

        result = parse_sbom(SAMPLE_CYCLONEDX)
        vr = result.validation_report

        # 必填字段检查
        assert hasattr(vr, "valid")
        assert hasattr(vr, "format")
        assert hasattr(vr, "version")
        assert hasattr(vr, "missing_fields")
        assert hasattr(vr, "warnings")

        # 类型检查
        assert isinstance(vr.valid, bool)
        assert isinstance(vr.format, str)
        assert isinstance(vr.missing_fields, list)
        assert isinstance(vr.warnings, list)

        # format 应为 cyclonedx
        assert vr.format == "cyclonedx"

    def test_excel_validation_report_fields(self):
        """验证 Excel 校验报告包含所有必填字段"""
        from src.modules.m2_parser.router import parse_sbom

        result = parse_sbom(SAMPLE_EXCEL)
        vr = result.validation_report

        # 必填字段检查
        assert hasattr(vr, "valid")
        assert hasattr(vr, "format")
        assert hasattr(vr, "missing_fields")
        assert hasattr(vr, "warnings")

        # 类型检查
        assert isinstance(vr.valid, bool)
        assert isinstance(vr.format, str)
        assert isinstance(vr.missing_fields, list)
        assert isinstance(vr.warnings, list)

        # format 应为 excel
        assert vr.format == "excel"

    def test_spdx_validation_report_fields(self):
        """验证 SPDX 校验报告包含所有必填字段"""
        from src.modules.m2_parser.router import parse_sbom

        result = parse_sbom(SAMPLE_SPDX)
        vr = result.validation_report

        # 必填字段检查
        assert hasattr(vr, "valid")
        assert hasattr(vr, "format")
        assert hasattr(vr, "missing_fields")
        assert hasattr(vr, "warnings")

        # 类型检查
        assert isinstance(vr.valid, bool)
        assert isinstance(vr.format, str)
        assert isinstance(vr.missing_fields, list)
        assert isinstance(vr.warnings, list)

        # format 应为 spdx
        assert vr.format == "spdx"

    def test_cyclonedx_components_structure(self):
        """验证 CycloneDX 组件结构完整性"""
        from src.modules.m2_parser.router import parse_sbom

        result = parse_sbom(SAMPLE_CYCLONEDX)
        doc = result.document
        components = doc.components if hasattr(doc, "components") else []

        assert len(components) >= 3
        for comp in components:
            # 检查组件必要字段
            assert hasattr(comp, "name")
            assert hasattr(comp, "version")
            # license 和 purl 可选
            assert isinstance(comp.name, str)
            assert isinstance(comp.version, str)

    def test_spdx_components_structure(self):
        """验证 SPDX 组件结构完整性"""
        from src.modules.m2_parser.router import parse_sbom

        result = parse_sbom(SAMPLE_SPDX)
        doc = result.document
        components = doc.components if hasattr(doc, "components") else []

        assert len(components) >= 3
        for comp in components:
            assert hasattr(comp, "name")
            assert hasattr(comp, "version")
            assert isinstance(comp.name, str)
            assert isinstance(comp.version, str)

    def test_excel_components_structure(self):
        """验证 Excel 组件结构完整性（可能有缺失字段）"""
        from src.modules.m2_parser.router import parse_sbom

        result = parse_sbom(SAMPLE_EXCEL)
        doc = result.document
        components = doc.components if hasattr(doc, "components") else []

        assert len(components) >= 1
        for comp in components:
            # Excel 可能字段不完整
            assert hasattr(comp, "name")
            assert isinstance(comp.name, str)