"""CLI 合同生成命令测试：测试 generate-contract 命令的参数解析与文件输出"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from src.cli import cli

runner = CliRunner(mix_stderr=False)


class TestGenerateContractCommand:
    """测试 generate-contract 命令的参数解析与文件输出"""

    def test_generate_contract_basic(self):
        """测试基本合同生成：所有必填参数"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract.docx")
            result = runner.invoke(
                cli,
                [
                    "contract", "generate-contract",
                    "--vendor", "测试HIS厂商",
                    "--system", "医院信息系统",
                    "--type", "his",
                    "--output", output_path,
                ],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}\nstdout: {result.stdout}"
            assert Path(output_path).exists(), f"输出文件不存在：{output_path}"
            assert Path(output_path).stat().st_size > 0, "输出文件为空"

    def test_generate_contract_with_compliance_level(self):
        """测试带合规等级的合同生成"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract_compliance.docx")
            result = runner.invoke(
                cli,
                [
                    "contract", "generate-contract",
                    "--vendor", "某科技",
                    "--system", "手麻系统",
                    "--type", "手麻",
                    "--compliance", "A",
                    "--output", output_path,
                ],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"

    def test_generate_contract_with_delivery_date(self):
        """测试带交付日期的合同生成"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract_delivery.docx")
            result = runner.invoke(
                cli,
                [
                    "contract", "generate-contract",
                    "--vendor", "测试ICU厂商",
                    "--system", "重症系统",
                    "--type", "icu",
                    "--delivery", "2026-12-31",
                    "--output", output_path,
                ],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"

    def test_generate_contract_with_verbose(self):
        """测试 verbose 模式"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract_verbose.docx")
            result = runner.invoke(
                cli,
                [
                    "contract", "generate-contract",
                    "--vendor", "测试厂商",
                    "--system", "检验系统",
                    "--type", "lis",
                    "--output", output_path,
                    "--verbose",
                ],
            )
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}\nstdout: {result.stdout}"
            # verbose 模式会输出详细信息（可能在 stderr 或 stdout）
            combined_output = result.stderr + result.stdout
            assert "厂商名称" in combined_output or "测试厂商" in combined_output

    def test_generate_contract_missing_vendor(self):
        """测试缺少厂商名称参数"""
        result = runner.invoke(
            cli,
            [
                "contract", "generate-contract",
                "--system", "医院信息系统",
                "--type", "his",
            ],
        )
        assert result.exit_code != 0, "缺少必填参数应该失败"

    def test_generate_contract_missing_system(self):
        """测试缺少系统名称参数"""
        result = runner.invoke(
            cli,
            [
                "contract", "generate-contract",
                "--vendor", "测试厂商",
                "--type", "his",
            ],
        )
        assert result.exit_code != 0, "缺少必填参数应该失败"

    def test_generate_contract_missing_type(self):
        """测试缺少系统类型参数"""
        result = runner.invoke(
            cli,
            [
                "contract", "generate-contract",
                "--vendor", "测试厂商",
                "--system", "医院信息系统",
            ],
        )
        assert result.exit_code != 0, "缺少必填参数应该失败"

    def test_generate_contract_invalid_type_warning(self):
        """测试非标准系统类型产生警告但仍正常生成"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract_unknown_type.docx")
            result = runner.invoke(
                cli,
                [
                    "contract", "generate-contract",
                    "--vendor", "测试厂商",
                    "--system", "医院信息系统",
                    "--type", "unknown_system_type",
                    "--output", output_path,
                ],
            )
            # 非标准类型应该产生警告但仍生成成功
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"

    def test_generate_contract_output_to_stdout(self):
        """测试不指定输出路径时的行为"""
        result = runner.invoke(
            cli,
            [
                "contract", "generate-contract",
                "--vendor", "测试厂商",
                "--system", "医院信息系统",
                "--type", "his",
            ],
        )
        # 默认输出到当前目录，不应输出到 stdout（应该输出到文件）
        # 此命令可能成功或失败，取决于当前目录是否可写

    def test_generate_contract_invalid_compliance_level(self):
        """测试无效合规等级时的默认行为"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "contract_invalid_compliance.docx")
            result = runner.invoke(
                cli,
                [
                    "contract", "generate-contract",
                    "--vendor", "测试厂商",
                    "--system", "医院信息系统",
                    "--type", "his",
                    "--compliance", "INVALID",
                    "--output", output_path,
                ],
            )
            # 无效合规等级应警告但仍使用默认值 B
            assert result.exit_code == 0, f"exit code: {result.exit_code}\nstderr: {result.stderr}"