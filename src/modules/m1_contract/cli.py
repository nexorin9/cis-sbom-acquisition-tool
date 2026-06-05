"""
M1 合同条款生成器：Typer CLI 命令

用法：
    python -m src.modules.m1_contract.cli generate-contract --vendor <name> --system <name> --type <type> --output <path>
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Optional

import typer

# 导入合同生成模块
from src.modules.m1_contract.template_builder import render_contract

cli = typer.Typer(help="SBOM 合同条款生成命令行工具")

# 合法的系统类型
VALID_SYSTEM_TYPES = {"his", "emr", "手麻", "icu", "输血", "lis", "ris", "pacs"}


def validate_vendor_name(vendor_name: str) -> str:
    """验证厂商名称"""
    if not vendor_name or not vendor_name.strip():
        typer.echo("错误：厂商名称不能为空", err=True)
        raise typer.Exit(1)
    return vendor_name.strip()


def validate_system_name(system_name: str) -> str:
    """验证系统名称"""
    if not system_name or not system_name.strip():
        typer.echo("错误：系统名称不能为空", err=True)
        raise typer.Exit(1)
    return system_name.strip()


def validate_system_type(system_type: str) -> str:
    """验证系统类型"""
    if system_type.lower() not in VALID_SYSTEM_TYPES:
        typer.echo(
            f"警告：系统类型 '{system_type}' 不在标准列表中，将原样保留",
            err=True,
        )
    return system_type.lower()


def validate_output_path(output_path: str) -> Path:
    """验证输出路径"""
    path = Path(output_path)
    if path.suffix.lower() not in (".docx", ""):
        typer.echo(
            f"警告：输出文件扩展名不是 .docx，将自动添加",
            err=True,
        )
        path = path.with_suffix(".docx")

    # 确保目录存在
    if path.parent and not path.parent.exists():
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            typer.echo(f"错误：无法创建目录 - {e}", err=True)
            raise typer.Exit(1)

    return path


def validate_compliance_level(level: Optional[str]) -> str:
    """验证合规等级"""
    if level is None:
        return "B"
    level = level.upper()
    if level not in ("A", "B", "C"):
        typer.echo(
            f"警告：合规等级 '{level}' 无效，默认为 B",
            err=True,
        )
        return "B"
    return level


@cli.command("generate-contract")
def generate_contract_cli(
    vendor: str = typer.Option(..., "--vendor", "-v", help="供应商名称"),
    system: str = typer.Option(..., "--system", "-s", help="系统名称（如：手麻系统）"),
    system_type: str = typer.Option(..., "--type", "-t", help="系统类型（his|emr|手麻|icu|输血|lis|ris|pacs）"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出 .docx 文件路径"),
    compliance_level: Optional[str] = typer.Option(None, "--compliance", "-c", help="合规等级（A/B/C，默认B）"),
    delivery_date: Optional[str] = typer.Option(None, "--delivery", "-d", help="交付截止日期（YYYY-MM-DD）"),
    verbose: bool = typer.Option(False, "--verbose", help="显示详细信息"),
) -> None:
    """
    生成 SBOM 交付要求合同附件 Word 文档。

    示例：
        python -m src.modules.m1_contract.cli generate-contract --vendor 测试厂商 --system 手麻系统 --type 手麻 --output contract.docx
    """
    try:
        # 验证参数
        vendor_name = validate_vendor_name(vendor)
        system_name = validate_system_name(system)
        system_type_validated = validate_system_type(system_type)
        compliance = validate_compliance_level(compliance_level)

        # 确定输出路径
        if output:
            output_path = validate_output_path(output)
        else:
            # 默认输出到当前目录
            default_name = f"SBOM合同_{vendor_name}_{system_name}.docx"
            output_path = Path.cwd() / default_name

        if verbose:
            typer.echo(f"厂商名称：{vendor_name}")
            typer.echo(f"系统名称：{system_name}")
            typer.echo(f"系统类型：{system_type_validated}")
            typer.echo(f"合规等级：{compliance}")
            typer.echo(f"输出路径：{output_path}")

        # 生成合同文档
        result_path = render_contract(
            vendor_name=vendor_name,
            system_name=system_name,
            system_type=system_type_validated,
            output_path=str(output_path),
            delivery_date=delivery_date,
            compliance_level=compliance,
        )

        typer.echo(f"合同文档已生成：{result_path}", err=True)

    except Exception as e:
        typer.echo(f"错误：生成失败 - {str(e)}", err=True)
        if verbose:
            import traceback
            traceback.print_exc()
        raise typer.Exit(1)


if __name__ == "__main__":
    cli()