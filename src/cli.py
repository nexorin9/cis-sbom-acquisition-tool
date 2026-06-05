"""
CIS SBOM Acquisition Tool - Typer CLI 主入口

集成所有子模块命令：
    python -m src.cli --help
    python -m src.cli contract generate-contract --help
    python -m src.cli sbom parse-sbom --help
    python -m src.cli vuln match-vulns --help
    python -m src.cli config show --help
    python -m src.cli vendor list --help
    python -m src.cli sbom list --help
"""

from __future__ import annotations

from typing import Optional

import typer

# 导入各模块 CLI 以注册子命令
# 这些导入会触发各模块 cli.py 中的 cli = typer.Typer() 实例化
# 并通过 add_typer 注册到主 CLI

# M1 合同条款生成器
from src.modules.m1_contract.cli import cli as contract_cli # noqa: F401

# M2 SBOM 解析引擎
from src.modules.m2_parser.cli import cli as sbom_parser_cli  # noqa: F401

# M3 漏洞匹配引擎
from src.modules.m3_vuln_matcher.cli import cli as vuln_cli  # noqa: F401

# M4 配置管理层
from src.modules.m4_config_mgr.cli import cli as config_mgmt_cli  # noqa: F401

# ---------------------------------------------------------------------------
# 主 CLI 应用
# ---------------------------------------------------------------------------

cli = typer.Typer(
    name="cis-sbom",
    help="医院CIS子系统供应商SBOM采集与漏洞暴露面评估工具",
    epilog=(
        "详细文档请参阅 README.md 或访问 /docs（启动服务后）\n\n"
        "示例：\n"
        "  python -m src.cli contract generate-contract --vendor 某HIS --system 手麻 --type 手麻 -o contract.docx\n"
        "  python -m src.cli sbom parse-sbom --input sample.cdx.json --output result.json\n"
        "  python -m src.cli vuln match-vulns --sbom sbom.json --vuln-db vulns.json -o report.html"
    ),
)

# 注册子命令组
cli.add_typer(contract_cli, name="contract")
cli.add_typer(sbom_parser_cli, name="sbom")
cli.add_typer(vuln_cli, name="vuln")
cli.add_typer(config_mgmt_cli, name="config")
# config_mgmt_cli 内部已包含 vendor 和 sbom 子命令组


# ---------------------------------------------------------------------------
# 全局选项
# ---------------------------------------------------------------------------

verbose_option = typer.Option(
    False,
    "--verbose",
    "-v",
    help="显示详细日志输出",
)

config_option = typer.Option(
    None,
    "--config",
    "-c",
    help="指定配置文件路径（默认使用 .env 和 config.yaml）",
)


# ---------------------------------------------------------------------------
# 全局命令
# ---------------------------------------------------------------------------

@cli.callback()
def main(
    ctx: typer.Context,
    verbose: bool = verbose_option,
    config: Optional[str] = config_option,
) -> None:
    """
    CIS SBOM Acquisition Tool - 医院CIS子系统供应商SBOM采集与漏洞暴露面评估工具

    提供合同条款生成、SBOM解析（CycloneDX/SPDX/Excel）、
    漏洞匹配（CVSS×业务影响评分）、厂商台账管理等功能。
    """
    # 将全局选项存入 context 供子命令使用
    ctx.obj = {
        "verbose": verbose,
        "config": config,
    }

    if verbose:
        typer.echo("[DEBUG]  verbose mode enabled", err=True)

    if config:
        typer.echo(f"[DEBUG] using config: {config}", err=True)


@cli.command("version")
def version() -> None:
    """
    显示工具版本号。
    """
    typer.echo("CIS SBOM Acquisition Tool v1.0.0")


if __name__ == "__main__":
    cli()