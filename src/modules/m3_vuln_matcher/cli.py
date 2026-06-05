"""
M3 漏洞匹配引擎：Typer CLI 命令

用法：
    python -m src.modules.m3_vuln_matcher.cli match-vulns --sbom <file> --vuln-db <file> --output <file> --format <html|json>
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

import typer

from src.config import get_settings
from src.modules.m2_parser.router import parse_sbom
from src.modules.m3_vuln_matcher.models import VulnDB
from src.modules.m3_vuln_matcher.version_matcher import match_components
from src.modules.m3_vuln_matcher.scorer import sort_vulns_by_risk
from src.modules.m3_vuln_matcher.report_generator import generate_html_report, generate_json_report
from src.modules.m3_vuln_matcher.alerter import check_and_alert

cli = typer.Typer(help="漏洞匹配命令行工具")


def validate_file_path(file_path: str, description: str = "文件") -> Path:
    """验证文件是否存在"""
    path = Path(file_path)
    if not path.exists():
        typer.echo(f"错误：{description}不存在 - {file_path}", err=True)
        raise typer.Exit(1)
    return path


@cli.command("match-vulns")
def match_vulns_cli(
    sbom: str = typer.Option(..., "--sbom", "-s", help="SBOM 文件路径（CycloneDX/SPDX/Excel JSON）"),
    vuln_db: str = typer.Option(..., "--vuln-db", "-v", help="漏洞库 JSON 文件路径"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="输出文件路径（默认输出到 stdout）"),
    format: str = typer.Option("html", "--format", "-f", help="输出格式：html 或 json"),
    vendor: Optional[str] = typer.Option(None, "--vendor", help="厂商名称（用于报告）"),
    system: Optional[str] = typer.Option(None, "--system", help="系统名称（用于报告）"),
    verbose: bool = typer.Option(False, "--verbose", "-vv", help="显示详细匹配信息"),
) -> None:
    """
    将 SBOM 与漏洞库进行匹配，生成漏洞暴露面评估报告。

    示例：
        python -m src.modules.m3_vuln_matcher.cli match-vulns \\
            --sbom sample.cdx.json --vuln-db cnvd_vulns.json \\
            --output report.html --format html --vendor 某HIS厂商 --system HIS
    """
    try:
        # 验证文件
        sbom_path = validate_file_path(sbom, "SBOM 文件")
        vuln_db_path = validate_file_path(vuln_db, "漏洞库文件")

        # 加载漏洞库
        vuln_db_instance = VulnDB()
        loaded = vuln_db_instance.load_from_json(str(vuln_db_path))
        if verbose:
            typer.echo(f"漏洞库加载完成：{loaded} 条记录")

        # 解析 SBOM
        if verbose:
            typer.echo(f"正在解析 SBOM：{sbom}")
        parse_result = parse_sbom(str(sbom_path))

        # 获取组件列表
        doc = parse_result.document
        # 兼容 SBOMDocument 和 SBOMDocumentSchema
        if hasattr(doc, "components"):
            components = doc.components
        else:
            components = []

        if verbose:
            typer.echo(f"SBOM 解析完成：{len(components)} 个组件")

        # 匹配漏洞
        matches = match_components(components, vuln_db_instance)
        if verbose:
            typer.echo(f"漏洞匹配完成：{len(matches)} 个匹配项")

        # 评分排序
        settings = get_settings()
        business_weight = settings.scoring.business_impact_weight
        sorted_matches = sort_vulns_by_risk(matches, business_impact_weight=business_weight)

        # 生成报告
        vendor_name = vendor or "未知厂商"
        system_name = system or "未知系统"
        generated_at = datetime.now()

        if format.lower() == "json":
            report_data = generate_json_report(sorted_matches, vendor_name, system_name, generated_at)
            json_output = json.dumps(report_data, ensure_ascii=False, indent=2)
            if output:
                output_path = Path(output)
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text(json_output, encoding="utf-8")
                typer.echo(f"JSON 报告已写入：{output}", err=True)
            else:
                typer.echo(json_output)
        else:
            html_output = generate_html_report(sorted_matches, vendor_name, system_name, generated_at)
            if output:
                output_path = Path(output)
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text(html_output, encoding="utf-8")
                typer.echo(f"HTML 报告已写入：{output}", err=True)
            else:
                typer.echo(html_output)

        # 触发告警
        if settings.alerting.enabled:
            sent = check_and_alert(sorted_matches, vendor_name, system_name)
            if verbose and sent > 0:
                typer.echo(f"告警已发送：{sent} 条")

        # 打印摘要
        total = len(sorted_matches)
        critical = sum(1 for m in sorted_matches if m.severity == "Critical")
        high = sum(1 for m in sorted_matches if m.severity == "High")
        medium = sum(1 for m in sorted_matches if m.severity == "Medium")
        low = sum(1 for m in sorted_matches if m.severity == "Low")

        typer.echo(f"\n漏洞匹配摘要：总计 {total} | Critical {critical} | High {high} | Medium {medium} | Low {low}", err=True)

    except Exception as e:
        typer.echo(f"错误：匹配失败 - {str(e)}", err=True)
        if verbose:
            import traceback
            traceback.print_exc()
        raise typer.Exit(1)


if __name__ == "__main__":
    cli()
