"""
M2 SBOM 解析引擎：Typer CLI 命令

用法：
    python -m src.modules.m2_parser.cli parse-sbom --input <file> --output <json>
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Optional

import typer

# 导入解析器模块
from src.modules.m2_parser.router import parse_sbom, UnsupportedFormatError

cli = typer.Typer(help="SBOM 解析命令行工具")


# 文件大小限制：50MB
MAX_FILE_SIZE = 50 * 1024 * 1024


def validate_file_path(file_path: str) -> Path:
    """验证文件是否存在"""
    path = Path(file_path)
    if not path.exists():
        typer.echo(f"错误：文件不存在 - {file_path}", err=True)
        raise typer.Exit(1)
    return path


def check_file_size(file_path: Path) -> None:
    """检查文件大小，超限则警告"""
    size = file_path.stat().st_size
    if size > MAX_FILE_SIZE:
        typer.echo(
            f"警告：文件大小 {size / (1024*1024):.1f}MB 超过 50MB 限制，将截断处理",
            err=True,
        )


@cli.command("parse-sbom")
def parse_sbom_cli(
    input: str = typer.Option(..., "--input", "-i", help="SBOM 输入文件路径"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出 JSON 文件路径（默认输出到 stdout）"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="显示详细解析信息"),
) -> None:
    """
    解析 SBOM 文件（CycloneDX/SPDX/Excel），输出统一 JSON 格式。

    示例：
        python -m src.modules.m2_parser.cli parse-sbom --input sample.cdx.json --output result.json
    """
    try:
        # 验证文件
        file_path = validate_file_path(input)

        # 检查文件大小
        check_file_size(file_path)

        # 解析 SBOM
        result = parse_sbom(str(file_path))

        # 构建输出
        output_data = result.to_dict()

        if verbose:
            typer.echo(f"格式：{result.format}")
            typer.echo(f"组件数：{len(result.document.components) if hasattr(result.document, 'components') else 'N/A'}")
            typer.echo(f"校验通过：{result.validation_report.valid}")
            if result.validation_report.warnings:
                typer.echo("警告：")
                for w in result.validation_report.warnings:
                    typer.echo(f"  - {w}")

        # 输出结果
        json_output = json.dumps(output_data, ensure_ascii=False, indent=2)

        if output:
            output_path = Path(output)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(json_output, encoding="utf-8")
            typer.echo(f"解析结果已写入：{output}", err=True)
        else:
            # 只输出 JSON 到 stdout，不加额外文字
            typer.echo(json_output)

    except UnsupportedFormatError as e:
        typer.echo(f"错误：不支持的 SBOM 格式 - {e.format}", err=True)
        raise typer.Exit(1)
    except Exception as e:
        typer.echo(f"错误：解析失败 - {str(e)}", err=True)
        if verbose:
            import traceback
            traceback.print_exc()
        raise typer.Exit(1)


if __name__ == "__main__":
    cli()