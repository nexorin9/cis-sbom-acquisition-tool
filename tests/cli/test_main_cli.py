"""CLI 完整测试套件：主入口与所有子命令"""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from src.cli import cli


runner = CliRunner(mix_stderr=False)


class TestMainCLI:
    """主 CLI 入口测试"""

    def test_main_help(self):
        """验证主 CLI --help 输出包含所有子命令"""
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}\nstdout: {result.stdout}"
        # 验证关键子命令存在
        assert "contract" in result.stdout
        assert "sbom" in result.stdout
        assert "vuln" in result.stdout
        assert "config" in result.stdout

    def test_version_command(self):
        """验证 version 命令输出版本号"""
        result = runner.invoke(cli, ["version"])
        assert result.exit_code == 0
        assert "v1.0.0" in result.stdout or "1.0.0" in result.stdout

    def test_verbose_flag(self):
        """验证 --verbose 全局选项不报错"""
        result = runner.invoke(cli, ["--verbose", "--help"])
        assert result.exit_code == 0

    def test_config_flag(self):
        """验证 --config 全局选项不报错"""
        result = runner.invoke(cli, ["--config", "/tmp/dummy.yaml", "--help"])
        assert result.exit_code == 0

    def test_unrecognized_command(self):
        """验证未知子命令返回非零退出码"""
        result = runner.invoke(cli, ["nonexistent-command"])
        assert result.exit_code != 0


class TestContractCommands:
    """合同生成子命令测试"""

    def test_generate_contract_help(self):
        """验证 generate-contract --help 可用"""
        result = runner.invoke(cli, ["contract", "generate-contract", "--help"])
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
        assert "vendor" in result.stdout
        assert "system" in result.stdout
        assert "type" in result.stdout


class TestSBOMCommands:
    """SBOM 解析子命令测试"""

    def test_parse_sbom_help(self):
        """验证 parse-sbom --help 可用"""
        result = runner.invoke(cli, ["sbom", "parse-sbom", "--help"])
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
        assert "--input" in result.stdout or "input" in result.stdout


class TestVulnCommands:
    """漏洞匹配子命令测试"""

    def test_match_vulns_help(self):
        """验证 match-vulns --help 可用"""
        result = runner.invoke(cli, ["vuln", "match-vulns", "--help"])
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
        assert "--sbom" in result.stdout
        assert "--vuln-db" in result.stdout


class TestConfigCommands:
    """配置管理子命令测试（M4 配置管理层）"""

    def test_config_config_show_help(self):
        """验证 config config show --help 可用（M4 config 子命令）"""
        result = runner.invoke(cli, ["config", "config", "show", "--help"])
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"

    def test_config_config_update_help(self):
        """验证 config config update --help 可用（M4 config 子命令）"""
        result = runner.invoke(cli, ["config", "config", "update", "--help"])
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"


class TestVendorCommands:
    """厂商台账子命令测试（M4 vendor 子命令组）"""

    def test_vendor_list_help(self):
        """验证 config vendor list --help 可用（vendor 是 config 的子命令）"""
        result = runner.invoke(cli, ["config", "vendor", "list", "--help"])
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"

    def test_vendor_add_help(self):
        """验证 config vendor add --help 可用"""
        result = runner.invoke(cli, ["config", "vendor", "add", "--help"])
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"


class TestSBOMRecordCommands:
    """SBOM 记录台账子命令测试（M4 sbom 子命令组）"""

    def test_sbom_list_help(self):
        """验证 config sbom list --help 可用（sbom M4 是 config 的子命令）"""
        result = runner.invoke(cli, ["config", "sbom", "list", "--help"])
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"

    def test_sbom_latest_help(self):
        """验证 config sbom latest --help 可用"""
        result = runner.invoke(cli, ["config", "sbom", "latest", "--help"])
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"

    def test_sbom_diff_help(self):
        """验证 config sbom diff --help 可用"""
        result = runner.invoke(cli, ["config", "sbom", "diff", "--help"])
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"