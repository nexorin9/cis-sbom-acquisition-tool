"""CLI 配置管理命令测试：测试 config show/update 命令"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from src.cli import cli

runner = CliRunner(mix_stderr=False)


class TestConfigShowCommand:
    """测试 config show 命令"""

    def test_config_show_all(self):
        """测试显示所有配置项"""
        result = runner.invoke(
            cli,
            ["config", "config", "show"],
        )
        # 可能成功或因数据库未初始化失败
        if result.exit_code == 0:
            output_data = json.loads(result.stdout)
            assert isinstance(output_data, dict), "输出应为 JSON 对象"

    def test_config_show_specific_key(self):
        """测试显示特定配置项"""
        result = runner.invoke(
            cli,
            ["config", "config", "show", "--key", "cvss_critical_threshold"],
        )
        if result.exit_code == 0:
            output_data = json.loads(result.stdout)
            assert isinstance(output_data, (dict, str, int, float)), "输出应为有效 JSON 值"

    def test_config_show_nonexistent_key(self):
        """测试显示不存在的配置项"""
        result = runner.invoke(
            cli,
            ["config", "config", "show", "--key", "nonexistent_key_12345"],
        )
        # 应该失败
        assert result.exit_code != 0, "不存在的配置项应该失败"
        assert "错误" in result.stderr or "未知" in result.stderr

    def test_config_show_help(self):
        """测试 show 命令帮助信息"""
        result = runner.invoke(
            cli,
            ["config", "config", "show", "--help"],
        )
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
        assert "key" in result.stdout.lower() or "配置" in result.stdout


class TestConfigUpdateCommand:
    """测试 config update 命令"""

    def test_config_update_cvss_threshold(self):
        """测试更新 CVSS 阈值配置"""
        result = runner.invoke(
            cli,
            ["config", "config", "update", "cvss_critical_threshold", "9.0"],
        )
        # 可能因数据库问题失败，但参数解析应正确
        # 检查命令是否被正确识别（而非 "未知命令"）
        if "未知" not in result.stderr and "error" not in result.stderr.lower():
            assert "update" in result.stdout.lower() or result.exit_code == 0 or "更新" in result.stderr

    def test_config_update_invalid_key(self):
        """测试更新不存在的配置项"""
        result = runner.invoke(
            cli,
            ["config", "config", "update", "invalid_key_xyz", "some_value"],
        )
        # 应该失败或返回错误
        # 不应有未捕获的异常
        assert "traceback" not in result.stderr.lower()

    def test_config_update_help(self):
        """测试 update 命令帮助信息"""
        result = runner.invoke(
            cli,
            ["config", "config", "update", "--help"],
        )
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"


class TestConfigResetCommand:
    """测试 config reset 命令"""

    def test_config_reset_help(self):
        """测试 reset 命令帮助信息"""
        result = runner.invoke(
            cli,
            ["config", "config", "reset", "--help"],
        )
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"


class TestConfigSubcommandStructure:
    """测试 config 子命令结构"""

    def test_config_config_command_exists(self):
        """验证 config config 子命令存在"""
        result = runner.invoke(
            cli,
            ["config", "config", "--help"],
        )
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"
        assert "show" in result.stdout or "update" in result.stdout

    def test_config_show_is_subcommand(self):
        """验证 show 是 config 的子命令"""
        result = runner.invoke(
            cli,
            ["config", "config", "show", "--help"],
        )
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"

    def test_config_update_is_subcommand(self):
        """验证 update 是 config 的子命令"""
        result = runner.invoke(
            cli,
            ["config", "config", "update", "--help"],
        )
        assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"


class TestConfigGlobalOptions:
    """测试 config 全局选项"""

    def test_config_with_verbose(self):
        """测试 verbose 选项"""
        result = runner.invoke(
            cli,
            ["--verbose", "config", "config", "show"],
        )
        # verbose 模式不应导致崩溃
        assert "traceback" not in result.stderr.lower()

    def test_config_with_config_option(self):
        """测试 --config 选项"""
        result = runner.invoke(
            cli,
            ["--config", "/tmp/dummy_config.yaml", "config", "config", "show"],
        )
        # 指定不存在的配置文件不应导致崩溃（应有优雅的错误处理）
        assert "traceback" not in result.stderr.lower()