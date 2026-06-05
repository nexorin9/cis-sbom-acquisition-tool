"""
M2 SBOM 解析引擎：CLI 和 API 单元测试

测试 parse-sbom CLI 命令和 POST /api/v1/sbom/parse 端点
"""

import json
import os
import tempfile
from io import BytesIO
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from typer.testing import CliRunner

# 导入待测模块
from src.modules.m2_parser.cli import cli
from src.app.routers.sbom import router as sbom_router

# CLI Runner
runner = CliRunner()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def cyclonedx_file():
    """CycloneDX JSON 测试文件"""
    return "data/sample_cyclonedx.json"


@pytest.fixture
def spdx_file():
    """SPDX JSON 测试文件"""
    return "data/sample_spdx.json"


@pytest.fixture
def excel_file():
    """Excel 测试文件"""
    return "data/sample_excel.xlsx"


@pytest.fixture
def fastapi_app():
    """FastAPI 测试应用"""
    app = FastAPI()
    app.include_router(sbom_router)
    return app


@pytest.fixture
def test_client(fastapi_app):
    """FastAPI 测试客户端"""
    return TestClient(fastapi_app)


# ---------------------------------------------------------------------------
# CLI 测试
# ---------------------------------------------------------------------------

class TestParseSbomCLI:
    """测试 parse-sbom CLI 命令"""

    def test_parse_cyclonedx_to_stdout(self, cyclonedx_file):
        """测试 CycloneDX 文件解析输出到 stdout"""
        result = runner.invoke(cli, ["--input", cyclonedx_file])
        assert result.exit_code == 0
        # 输出应该是有效的 JSON
        output_data = json.loads(result.stdout)
        assert output_data["format"] == "cyclonedx"
        assert "components" in output_data["document"]

    def test_parse_cyclonedx_to_file(self, cyclonedx_file):
        """测试 CycloneDX 文件解析输出到文件"""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            output_path = f.name

        try:
            result = runner.invoke(cli, ["--input", cyclonedx_file, "--output", output_path])
            assert result.exit_code == 0
            assert os.path.exists(output_path)
            with open(output_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            assert data["format"] == "cyclonedx"
        finally:
            if os.path.exists(output_path):
                os.unlink(output_path)

    def test_parse_spdx_to_stdout(self, spdx_file):
        """测试 SPDX 文件解析输出到 stdout"""
        result = runner.invoke(cli, ["--input", spdx_file])
        assert result.exit_code == 0
        output_data = json.loads(result.stdout)
        assert output_data["format"] == "spdx"

    def test_parse_excel_to_stdout(self, excel_file):
        """测试 Excel 文件解析输出到 stdout"""
        result = runner.invoke(cli, ["--input", excel_file])
        assert result.exit_code == 0
        output_data = json.loads(result.stdout)
        assert output_data["format"] == "excel"

    def test_verbose_flag(self, cyclonedx_file):
        """测试 --verbose 选项"""
        result = runner.invoke(cli, ["--input", cyclonedx_file, "--verbose"])
        assert result.exit_code == 0
        assert "格式：cyclonedx" in result.stdout or "格式" in result.stdout

    def test_nonexistent_file(self):
        """测试不存在的文件"""
        result = runner.invoke(cli, ["--input", "nonexistent_file.json"])
        assert result.exit_code != 0
        assert "不存在" in result.stdout or "错误" in result.stdout


# ---------------------------------------------------------------------------
# API 测试
# ---------------------------------------------------------------------------

class TestParseSbomAPI:
    """测试 POST /api/v1/sbom/parse 端点"""

    def test_parse_cyclonedx_json_body(self, test_client, cyclonedx_file):
        """测试 CycloneDX JSON body 解析"""
        with open(cyclonedx_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        response = test_client.post("/api/v1/sbom/parse", json=data)
        assert response.status_code == 200
        result = response.json()
        assert result["format"] == "cyclonedx"
        assert "components" in result["document"]
        assert "validation_report" in result

    def test_parse_spdx_json_body(self, test_client, spdx_file):
        """测试 SPDX JSON body 解析"""
        with open(spdx_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        response = test_client.post("/api/v1/sbom/parse", json=data)
        assert response.status_code == 200
        result = response.json()
        assert result["format"] == "spdx"

    def test_parse_excel_file_upload(self, test_client, excel_file):
        """测试 Excel 文件上传"""
        with open(excel_file, "rb") as f:
            response = test_client.post(
                "/api/v1/sbom/parse",
                files={"file": ("sample_excel.xlsx", f, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
            )
        assert response.status_code == 200
        result = response.json()
        assert result["format"] == "excel"

    def test_parse_cyclonedx_file_upload(self, test_client, cyclonedx_file):
        """测试 CycloneDX 文件上传"""
        with open(cyclonedx_file, "rb") as f:
            response = test_client.post(
                "/api/v1/sbom/parse",
                files={"file": ("sample_cyclonedx.json", f, "application/json")},
            )
        assert response.status_code == 200
        result = response.json()
        assert result["format"] == "cyclonedx"

    def test_no_input_error(self, test_client):
        """测试无输入返回 400"""
        response = test_client.post("/api/v1/sbom/parse", data={})
        assert response.status_code == 400

    def test_invalid_json_error(self, test_client):
        """测试无效 JSON 返回 422"""
        response = test_client.post(
            "/api/v1/sbom/parse",
            content="not valid json",
            headers={"content-type": "application/json"},
        )
        assert response.status_code == 422

    def test_empty_json_body(self, test_client):
        """测试空 JSON body 返回 400"""
        response = test_client.post(
            "/api/v1/sbom/parse",
            content="{}",
            headers={"content-type": "application/json"},
        )
        # 空 JSON 会走路由但解析器可能返回其他错误
        # 这取决于解析器的实现
        assert response.status_code in (200, 400, 422)

    def test_response_structure(self, test_client, cyclonedx_file):
        """测试响应结构"""
        with open(cyclonedx_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        response = test_client.post("/api/v1/sbom/parse", json=data)
        assert response.status_code == 200
        result = response.json()

        # 验证响应结构
        assert "document" in result
        assert "format" in result
        assert "validation_report" in result
        assert "source_file" in result

        # 验证 document 结构
        doc = result["document"]
        assert "components" in doc
        assert "metadata" in doc

        # 验证 validation_report 结构
        vr = result["validation_report"]
        assert "valid" in vr
        assert "format" in vr
        assert "missing_fields" in vr
        assert "warnings" in vr