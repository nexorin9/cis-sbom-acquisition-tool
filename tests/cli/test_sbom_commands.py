"""CLI SBOM 解析命令测试：测试 parse-sbom 命令"""

from __future__ import annotations

import json
import os
import tempfile

import pytest
from typer.testing import CliRunner

from src.cli import cli

runner = CliRunner(mix_stderr=False)

#合成 SBOM 文件路径
DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data")
SAMPLE_CYCLONEDX = os.path.join(DATA_DIR, "sample_cyclonedx.json")
SAMPLE_SPDX = os.path.join(DATA_DIR, "sample_spdx.json")
SAMPLE_EXCEL = os.path.join(DATA_DIR, "sample_excel.xlsx")


class TestParseSBOMCommand:
    """测试 parse-sbom 命令的参数解析与输出"""

    def test_parse_sbom_cyclonedx_to_stdout(self):
        """测试解析 CycloneDX SBOM 并输出到 stdout"""
        result = runner.invoke(
            cli,
            ["sbom", "parse-sbom", "--input", SAMPLE_CYCLONEDX],
        )
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}\nstdout: {result.stdout}"
        # 输出应为有效 JSON
        output_data = json.loads(result.stdout)
        assert "document" in output_data or "format" in output_data

    def test_parse_sbom_cyclonedx_to_file(self):
        """测试解析 CycloneDX SBOM 并输出到文件"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "parsed_sbom.json")
            result = runner.invoke(
                cli,
                ["sbom", "parse-sbom", "--input", SAMPLE_CYCLONEDX, "--output", output_path],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
            assert os.path.exists(output_path), f"输出文件不存在：{output_path}"
            with open(output_path, encoding="utf-8") as f:
                output_data = json.load(f)
            assert "document" in output_data or "format" in output_data

    def test_parse_sbom_spdx_to_stdout(self):
        """测试解析 SPDX SBOM 并输出到 stdout"""
        result = runner.invoke(
            cli,
            ["sbom", "parse-sbom", "--input", SAMPLE_SPDX],
        )
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
        output_data = json.loads(result.stdout)
        assert "document" in output_data or "format" in output_data

    def test_parse_sbom_excel_to_stdout(self):
        """测试解析 Excel SBOM 并输出到 stdout"""
        result = runner.invoke(
            cli,
            ["sbom", "parse-sbom", "--input", SAMPLE_EXCEL],
        )
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
        output_data = json.loads(result.stdout)
        assert "document" in output_data or "format" in output_data

    def test_parse_sbom_with_verbose(self):
        """测试 verbose 模式输出详细信息"""
        result = runner.invoke(
            cli,
            ["sbom", "parse-sbom", "--input", SAMPLE_CYCLONEDX, "--verbose"],
        )
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}\nstdout: {result.stdout}"
        # verbose 模式应输出额外信息（可能在 stderr 或 stdout）
        combined_output = result.stderr + result.stdout
        assert "格式" in combined_output or "组件数" in combined_output or "校验" in combined_output or "解析" in combined_output

    def test_parse_sbom_nonexistent_file(self):
        """测试解析不存在的文件"""
        result = runner.invoke(
            cli,
            ["sbom", "parse-sbom", "--input", "/nonexistent/file.json"],
        )
        assert result.exit_code != 0, "不存在的文件应该失败"
        assert "不存在" in result.stderr or "错误" in result.stderr

    def test_parse_sbom_missing_input(self):
        """测试缺少输入文件参数"""
        result = runner.invoke(
            cli,
            ["sbom", "parse-sbom"],
        )
        assert result.exit_code != 0, "缺少必填参数应该失败"

    def test_parse_sbom_output_file_created(self):
        """测试输出文件确实被创建且包含有效数据"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "sbom_output.json")
            result = runner.invoke(
                cli,
                ["sbom", "parse-sbom", "--input", SAMPLE_CYCLONEDX, "--output", output_path],
            )
            assert result.exit_code == 0
            # 验证文件存在且非空
            file_size = os.path.getsize(output_path)
            assert file_size > 0, "输出文件为空"
            # 验证是有效 JSON
            with open(output_path, encoding="utf-8") as f:
                content = f.read()
            json.loads(content)  # 应不抛异常


class TestParseSBOMRouting:
    """测试 SBOM 格式自动路由"""

    def test_parse_sbom_cyclonedx_format_detected(self):
        """测试 CycloneDX 格式被正确识别"""
        result = runner.invoke(
            cli,
            ["sbom", "parse-sbom", "--input", SAMPLE_CYCLONEDX],
        )
        assert result.exit_code == 0
        output_data = json.loads(result.stdout)
        # 格式字段应指明 CycloneDX
        assert output_data.get("format", "").lower() in ["cyclonedx", "cdx"] or "cyclonedx" in result.stderr.lower()

    def test_parse_sbom_spdx_format_detected(self):
        """测试 SPDX 格式被正确识别"""
        result = runner.invoke(
            cli,
            ["sbom", "parse-sbom", "--input", SAMPLE_SPDX],
        )
        assert result.exit_code == 0
        output_data = json.loads(result.stdout)
        # 格式字段应指明 SPDX
        assert output_data.get("format", "").lower() == "spdx" or "spdx" in result.stderr.lower()

    def test_parse_sbom_excel_format_detected(self):
        """测试 Excel 格式被正确识别"""
        result = runner.invoke(
            cli,
            ["sbom", "parse-sbom", "--input", SAMPLE_EXCEL],
        )
        assert result.exit_code == 0
        output_data = json.loads(result.stdout)
        # 格式字段应指明 Excel
        assert output_data.get("format", "").lower() == "excel" or "excel" in result.stderr.lower()