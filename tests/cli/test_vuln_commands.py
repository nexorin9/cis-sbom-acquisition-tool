"""CLI 漏洞匹配命令测试：测试 match-vulns 命令"""

from __future__ import annotations

import json
import os
import tempfile

import pytest
from typer.testing import CliRunner

from src.cli import cli

runner = CliRunner(mix_stderr=False)

# 合成 SBOM 和漏洞库文件路径
DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data")
SAMPLE_CYCLONEDX = os.path.join(DATA_DIR, "sample_cyclonedx.json")
SAMPLE_VULN_DB = os.path.join(DATA_DIR, "sample_vuln_db.json")


class TestMatchVulnsCommand:
    """测试 match-vulns 命令的参数解析与报告生成"""

    def test_match_vulns_html_report_to_file(self):
        """测试生成 HTML 漏洞报告到文件"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "vuln_report.html")
            result = runner.invoke(
                cli,
                [
                    "vuln", "match-vulns",
                    "--sbom", SAMPLE_CYCLONEDX,
                    "--vuln-db", SAMPLE_VULN_DB,
                    "--output", output_path,
                    "--format", "html",
                ],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}\nstdout: {result.stdout}"
            assert os.path.exists(output_path), f"输出文件不存在：{output_path}"
            content = open(output_path, encoding="utf-8").read()
            assert len(content) > 0, "HTML 报告为空"
            # HTML 应包含基本标签
            assert "<html" in content.lower() or "<!doctype" in content.lower()

    def test_match_vulns_json_report_to_file(self):
        """测试生成 JSON 漏洞报告到文件"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "vuln_report.json")
            result = runner.invoke(
                cli,
                [
                    "vuln", "match-vulns",
                    "--sbom", SAMPLE_CYCLONEDX,
                    "--vuln-db", SAMPLE_VULN_DB,
                    "--output", output_path,
                    "--format", "json",
                ],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
            assert os.path.exists(output_path), f"输出文件不存在：{output_path}"
            with open(output_path, encoding="utf-8") as f:
                report_data = json.load(f)
            assert isinstance(report_data, dict), "JSON 报告应该是字典"

    def test_match_vulns_to_stdout(self):
        """测试输出到 stdout（默认 HTML）"""
        result = runner.invoke(
            cli,
            [
                "vuln", "match-vulns",
                "--sbom", SAMPLE_CYCLONEDX,
                "--vuln-db", SAMPLE_VULN_DB,
            ],
        )
        # 默认输出 HTML 到 stdout
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
        assert "<html" in result.stdout.lower() or "<!doctype" in result.stdout.lower()

    def test_match_vulns_with_vendor_system(self):
        """测试带厂商和系统名称的报告"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "vuln_report_custom.html")
            result = runner.invoke(
                cli,
                [
                    "vuln", "match-vulns",
                    "--sbom", SAMPLE_CYCLONEDX,
                    "--vuln-db", SAMPLE_VULN_DB,
                    "--vendor", "某HIS厂商",
                    "--system", "HIS系统",
                    "--output", output_path,
                ],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
            # 报告中应包含自定义的厂商和系统名称
            content = open(output_path, encoding="utf-8").read()
            assert "某HIS厂商" in content or "HIS" in content

    def test_match_vulns_with_verbose(self):
        """测试 verbose 模式输出详细信息"""
        result = runner.invoke(
            cli,
            [
                "vuln", "match-vulns",
                "--sbom", SAMPLE_CYCLONEDX,
                "--vuln-db", SAMPLE_VULN_DB,
                "--verbose",
            ],
        )
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
        # verbose 模式应输出匹配详情
        assert "漏洞库加载" in result.stderr or "SBOM 解析" in result.stderr or "漏洞匹配" in result.stderr

    def test_match_vulns_missing_sbom(self):
        """测试缺少 SBOM 参数"""
        result = runner.invoke(
            cli,
            [
                "vuln", "match-vulns",
                "--vuln-db", SAMPLE_VULN_DB,
            ],
        )
        assert result.exit_code != 0, "缺少必填参数应该失败"

    def test_match_vulns_missing_vuln_db(self):
        """测试缺少漏洞库参数"""
        result = runner.invoke(
            cli,
            [
                "vuln", "match-vulns",
                "--sbom", SAMPLE_CYCLONEDX,
            ],
        )
        assert result.exit_code != 0, "缺少必填参数应该失败"

    def test_match_vulns_nonexistent_sbom(self):
        """测试不存在的 SBOM 文件"""
        result = runner.invoke(
            cli,
            [
                "vuln", "match-vulns",
                "--sbom", "/nonexistent/sbom.json",
                "--vuln-db", SAMPLE_VULN_DB,
            ],
        )
        assert result.exit_code != 0, "不存在的文件应该失败"
        assert "不存在" in result.stderr or "错误" in result.stderr

    def test_match_vulns_nonexistent_vuln_db(self):
        """测试不存在的漏洞库文件"""
        result = runner.invoke(
            cli,
            [
                "vuln", "match-vulns",
                "--sbom", SAMPLE_CYCLONEDX,
                "--vuln-db", "/nonexistent/vuln_db.json",
            ],
        )
        assert result.exit_code != 0, "不存在的文件应该失败"
        assert "不存在" in result.stderr or "错误" in result.stderr


class TestMatchVulnsOutput:
    """测试漏洞匹配输出内容"""

    def test_match_vulns_detects_log4j(self):
        """测试能检测到 log4j 漏洞"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "vuln_report.html")
            result = runner.invoke(
                cli,
                [
                    "vuln", "match-vulns",
                    "--sbom", SAMPLE_CYCLONEDX,
                    "--vuln-db", SAMPLE_VULN_DB,
                    "--output", output_path,
                    "--format", "html",
                ],
            )
            assert result.exit_code == 0
            content = open(output_path, encoding="utf-8").read()
            # log4j-core 2.0.0-beta 在漏洞范围内，应被检测到
            assert "CVE-2021-44228" in content or "log4j" in content.lower()

    def test_match_vulns_summary_output(self):
        """测试漏洞匹配摘要输出"""
        result = runner.invoke(
            cli,
            [
                "vuln", "match-vulns",
                "--sbom", SAMPLE_CYCLONEDX,
                "--vuln-db", SAMPLE_VULN_DB,
            ],
        )
        assert result.exit_code == 0
        # 摘要应包含统计信息
        assert "Critical" in result.stderr or "High" in result.stderr or "Medium" in result.stderr

    def test_match_vulns_json_structure(self):
        """测试 JSON 报告结构"""
        result = runner.invoke(
            cli,
            [
                "vuln", "match-vulns",
                "--sbom", SAMPLE_CYCLONEDX,
                "--vuln-db", SAMPLE_VULN_DB,
                "--format", "json",
            ],
        )
        assert result.exit_code == 0
        report_data = json.loads(result.stdout)
        # JSON 报告应包含基本结构
        assert isinstance(report_data, dict)