"""
M1 合同条款生成器：CLI 和 API 单元测试

测试 generate-contract CLI 命令和 POST /api/v1/contract/generate 端点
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
from src.modules.m1_contract.cli import cli
from src.app.routers.contract import router as contract_router

# CLI Runner
runner = CliRunner()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def fastapi_app():
    """FastAPI 测试应用"""
    app = FastAPI()
    app.include_router(contract_router)
    return app


@pytest.fixture
def test_client(fastapi_app):
    """FastAPI 测试客户端"""
    return TestClient(fastapi_app)


@pytest.fixture
def temp_output_dir():
    """临时输出目录"""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield tmpdir


# ---------------------------------------------------------------------------
# CLI 测试
# ---------------------------------------------------------------------------

class TestGenerateContractCLI:
    """测试 generate-contract CLI 命令"""

    def test_generate_contract_basic(self, temp_output_dir):
        """测试基本合同生成"""
        output_path = os.path.join(temp_output_dir, "test_contract.docx")
        result = runner.invoke(cli, [
            "--vendor", "测试厂商",
            "--system", "手麻系统",
            "--type", "手麻",
            "--output", output_path,
        ])
        assert result.exit_code == 0, f"CLI failed: {result.stdout}\n{result.stderr}"
        assert os.path.exists(output_path), f"Output file not created: {output_path}"
        # 验证文件非空
        assert os.path.getsize(output_path) > 0, "Output file is empty"

    def test_generate_contract_all_args(self, temp_output_dir):
        """测试所有参数合同生成"""
        output_path = os.path.join(temp_output_dir, "test_contract_full.docx")
        result = runner.invoke(cli, [
            "--vendor", "全功能测试厂商",
            "--system", "手术麻醉系统",
            "--type", "手麻",
            "--output", output_path,
            "--compliance", "A",
            "--delivery", "2026-12-31",
            "--verbose",
        ])
        assert result.exit_code == 0, f"CLI failed: {result.stdout}\n{result.stderr}"
        assert os.path.exists(output_path)
        # 验证 verbose 输出包含参数
        assert "测试厂商" in result.stdout or "全功能测试厂商" in result.stdout

    def test_generate_contract_default_output(self):
        """测试默认输出路径"""
        with runner.isolated_filesystem():
            result = runner.invoke(cli, [
                "--vendor", "默认输出测试",
                "--system", "HIS系统",
                "--type", "his",
            ])
            assert result.exit_code == 0, f"CLI failed: {result.stdout}\n{result.stderr}"
            # 应该在当前目录生成文件
            expected_file = "SBOM合同_默认输出测试_HIS系统.docx"
            assert os.path.exists(expected_file), f"Default output file not created: {expected_file}"

    def test_generate_contract_compliance_levels(self, temp_output_dir):
        """测试不同合规等级"""
        for level in ["A", "B", "C"]:
            output_path = os.path.join(temp_output_dir, f"test_contract_{level}.docx")
            result = runner.invoke(cli, [
                "--vendor", f"合规等级{level}测试",
                "--system", "测试系统",
                "--type", "emr",
                "--compliance", level,
                "--output", output_path,
            ])
            assert result.exit_code == 0, f"CLI failed for level {level}: {result.stdout}"
            assert os.path.exists(output_path)

    def test_generate_contract_empty_vendor_error(self):
        """测试空厂商名称错误"""
        result = runner.invoke(cli, [
            "--vendor", "",
            "--system", "测试系统",
            "--type", "his",
        ])
        assert result.exit_code != 0

    def test_generate_contract_empty_system_error(self):
        """测试空系统名称错误"""
        result = runner.invoke(cli, [
            "--vendor", "测试厂商",
            "--system", "",
            "--type", "his",
        ])
        assert result.exit_code != 0

    def test_generate_contract_invalid_compliance(self, temp_output_dir):
        """测试无效合规等级（应警告但仍生成）"""
        output_path = os.path.join(temp_output_dir, "test_contract_invalid.docx")
        result = runner.invoke(cli, [
            "--vendor", "测试厂商",
            "--system", "测试系统",
            "--type", "his",
            "--compliance", "X",
            "--output", output_path,
        ])
        # 应该退出成功，但有警告
        assert result.exit_code == 0
        assert os.path.exists(output_path)

    def test_generate_contract_help(self):
        """测试 --help 选项"""
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "generate-contract" in result.stdout


# ---------------------------------------------------------------------------
# API 测试
# ---------------------------------------------------------------------------

class TestGenerateContractAPI:
    """测试 POST /api/v1/contract/generate 端点"""

    def test_generate_contract_basic(self, test_client):
        """测试基本合同生成"""
        response = test_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "API测试厂商",
                "system_name": "手麻系统",
                "system_type": "手麻",
            },
        )
        assert response.status_code == 200, f"API failed: {response.text}"
        # 验证返回的是 Word 文档
        assert response.headers["content-type"] == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        # 验证文件名（URL编码的中文）
        content_disposition = response.headers.get("content-disposition", "")
        assert "SBOM" in content_disposition and ".docx" in content_disposition

    def test_generate_contract_with_all_params(self, test_client):
        """测试带所有参数的合同生成"""
        response = test_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "全功能API测试",
                "system_name": "手术麻醉信息系统",
                "system_type": "手麻",
                "compliance_level": "A",
                "delivery_date": "2026-12-31",
            },
        )
        assert response.status_code == 200
        assert response.headers["content-type"] == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

    def test_generate_contract_missing_vendor(self, test_client):
        """测试缺失厂商名称"""
        response = test_client.post(
            "/api/v1/contract/generate",
            params={
                "system_name": "测试系统",
                "system_type": "his",
            },
        )
        assert response.status_code == 422  # FastAPI validation error

    def test_generate_contract_missing_system(self, test_client):
        """测试缺失系统名称"""
        response = test_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "测试厂商",
                "system_type": "his",
            },
        )
        assert response.status_code == 422

    def test_generate_contract_missing_system_type(self, test_client):
        """测试缺失系统类型"""
        response = test_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "测试厂商",
                "system_name": "测试系统",
            },
        )
        assert response.status_code == 422

    def test_generate_contract_invalid_compliance(self, test_client):
        """测试无效合规等级"""
        response = test_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "测试厂商",
                "system_name": "测试系统",
                "system_type": "his",
                "compliance_level": "X",
            },
        )
        assert response.status_code == 400
        assert "compliance_level" in response.json()["detail"]

    def test_generate_contract_invalid_date_format(self, test_client):
        """测试无效日期格式"""
        response = test_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "测试厂商",
                "system_name": "测试系统",
                "system_type": "his",
                "delivery_date": "2026/12/31",  # 错误的格式
            },
        )
        assert response.status_code == 400
        assert "delivery_date" in response.json()["detail"]

    def test_generate_contract_different_system_types(self, test_client):
        """测试不同系统类型"""
        for system_type in ["his", "emr", "手麻", "icu", "输血"]:
            response = test_client.post(
                "/api/v1/contract/generate",
                params={
                    "vendor_name": f"{system_type}测试厂商",
                    "system_name": f"{system_type}系统",
                    "system_type": system_type,
                },
            )
            assert response.status_code == 200, f"Failed for system_type {system_type}: {response.text}"

    def test_generate_contract_compliance_levels(self, test_client):
        """测试不同合规等级"""
        for level in ["A", "B", "C"]:
            response = test_client.post(
                "/api/v1/contract/generate",
                params={
                    "vendor_name": f"合规{level}测试",
                    "system_name": "测试系统",
                    "system_type": "emr",
                    "compliance_level": level,
                },
            )
            assert response.status_code == 200, f"Failed for level {level}: {response.text}"

    def test_generate_contract_empty_vendor_name(self, test_client):
        """测试空厂商名称"""
        response = test_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "   ",  # 空白字符串
                "system_name": "测试系统",
                "system_type": "his",
            },
        )
        assert response.status_code == 400
        assert "vendor_name" in response.json()["detail"]

    def test_generate_contract_content_disposition(self, test_client):
        """测试 Content-Disposition 头包含正确文件名"""
        response = test_client.post(
            "/api/v1/contract/generate",
            params={
                "vendor_name": "文件名测试",
                "system_name": "测试系统",
                "system_type": "his",
            },
        )
        assert response.status_code == 200
        content_disposition = response.headers.get("content-disposition", "")
        # FastAPI 使用 RFC 5987 编码（URL编码），验证包含 SBOM 和 .docx
        assert "SBOM" in content_disposition and ".docx" in content_disposition