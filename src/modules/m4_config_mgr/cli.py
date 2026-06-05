"""
M4 配置管理层：Typer CLI 命令

用法：
    python -m src.modules.m4_config_mgr.cli --help
    python -m src.modules.m4_config_mgr.cli config show
    python -m src.modules.m4_config_mgr.cli config update <key> <value>
    python -m src.modules.m4_config_mgr.cli vendor add <name> <type> <tier>
    python -m src.modules.m4_config_mgr.cli vendor list
    python -m src.modules.m4_config_mgr.cli vendor show <id>
    python -m src.modules.m4_config_mgr.cli sbom list --vendor <id>
    python -m src.modules.m4_config_mgr.cli sbom latest --vendor <id>
    python -m src.modules.m4_config_mgr.cli sbom diff <id_a> <id_b>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import typer

# 导入数据库模块
from src.db.database import get_engine, get_session, init_database
from src.db.models import VendorDB, SBOMRecordDB  # noqa: F401 - 确保模型被导入以创建表

# 导入 CRUD 模块
from src.modules.m4_config_mgr.vendor_crud import VendorCRUD, VendorCreateSchema
from src.modules.m4_config_mgr.sbom_record_crud import SBOMRecordCRUD, SBOMRecordCreateSchema
from src.modules.m4_config_mgr.threshold_crud import ThresholdCRUD, CONFIG_DEFINITIONS

cli = typer.Typer(help="M4 配置管理层命令行工具")

# 有效的 tier 分级
VALID_TIERS = ["A", "B", "C"]

# 有效的合同状态
VALID_CONTRACT_STATUSES = ["pending", "active", "expired", "terminated"]


def get_db_session():
    """获取数据库会话"""
    engine = get_engine()
    # 确保数据库已初始化
    init_database(engine)
    Session = get_session(engine)
    return Session()


# ---------------------------------------------------------------------------
# config 子命令
# ---------------------------------------------------------------------------
config_cli = typer.Typer(help="配置管理命令")
cli.add_typer(config_cli, name="config")


@config_cli.command("show")
def config_show(
    key: Optional[str] = typer.Option(None, "--key", "-k", help="配置项名称"),
) -> None:
    """
    显示当前配置项的值。

    示例：
        python -m src.modules.m4_config_mgr.cli config show
        python -m src.modules.m4_config_mgr.cli config show --key cvss_critical_threshold
    """
    try:
        if key:
            # 显示单个配置项
            result = ThresholdCRUD.get_threshold(key)
            if result is None:
                typer.echo(f"错误：未知配置项 '{key}'", err=True)
                raise typer.Exit(1)
            typer.echo(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            # 显示所有配置项
            result = ThresholdCRUD.get_thresholds()
            typer.echo(json.dumps(result, ensure_ascii=False, indent=2))
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)


@config_cli.command("update")
def config_update(
    key: str = typer.Argument(..., help="配置项名称"),
    value: str = typer.Argument(..., help="配置项新值"),
) -> None:
    """
    更新配置项的值。

    示例：
        python -m src.modules.m4_config_mgr.cli config update cvss_critical_threshold 9.5
        python -m src.modules.m4_config_mgr.cli config update alert_enabled false
    """
    session = get_db_session()
    try:
        result = ThresholdCRUD.update_threshold(session, key, value)
        typer.echo(f"配置项 '{key}' 已更新：")
        typer.echo(json.dumps(result, ensure_ascii=False, indent=2))
    except ValueError as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    finally:
        session.close()


@config_cli.command("reset")
def config_reset(
    key: str = typer.Argument(..., help="配置项名称"),
) -> None:
    """
    重置配置项到默认值。

    示例：
        python -m src.modules.m4_config_mgr.cli config reset cvss_critical_threshold
    """
    session = get_db_session()
    try:
        result = ThresholdCRUD.reset_threshold(session, key)
        typer.echo(f"配置项 '{key}' 已重置到默认值：")
        typer.echo(json.dumps(result, ensure_ascii=False, indent=2))
    except ValueError as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    finally:
        session.close()


# ---------------------------------------------------------------------------
# vendor 子命令
# ---------------------------------------------------------------------------
vendor_cli = typer.Typer(help="厂商台账管理命令")
cli.add_typer(vendor_cli, name="vendor")


@vendor_cli.command("add")
def vendor_add(
    name: str = typer.Argument(..., help="厂商名称"),
    system_type: str = typer.Argument(..., help="系统类型（如：his, emr, 手麻）"),
    tier: str = typer.Argument("C", help="厂商分级（A/B/C，默认C）"),
    contact: Optional[str] = typer.Option(None, "--contact", "-c", help="联系人"),
    email: Optional[str] = typer.Option(None, "--email", "-e", help="联系邮箱"),
) -> None:
    """
    添加新厂商。

    示例：
        python -m src.modules.m4_config_mgr.cli vendor add "某科技" his A --contact "张工" --email "zhang@example.com"
    """
    session = get_db_session()
    try:
        # 验证 tier
        if tier not in VALID_TIERS:
            typer.echo(f"错误：无效的 tier '{tier}'，必须是 A/B/C 之一", err=True)
            raise typer.Exit(1)

        vendor_data = VendorCreateSchema(
            name=name,
            system_type=system_type,
            tier=tier,
            contact=contact,
            contact_email=email,
        )
        vendor = VendorCRUD.create_vendor(session, vendor_data)
        typer.echo(f"厂商已创建：")
        typer.echo(json.dumps(vendor.to_dict(), ensure_ascii=False, indent=2))
    except ValueError as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    finally:
        session.close()


@vendor_cli.command("list")
def vendor_list(
    tier: Optional[str] = typer.Option(None, "--tier", "-t", help="按 tier 过滤（A/B/C）"),
    limit: int = typer.Option(100, "--limit", "-l", help="返回数量上限"),
) -> None:
    """
    列出所有厂商。

    示例：
        python -m src.modules.m4_config_mgr.cli vendor list
        python -m src.modules.m4_config_mgr.cli vendor list --tier A
    """
    session = get_db_session()
    try:
        vendors = VendorCRUD.list_vendors(session, tier=tier, limit=limit)
        if not vendors:
            typer.echo("没有找到厂商记录")
            return
        for v in vendors:
            typer.echo(json.dumps(v.to_dict(), ensure_ascii=False, indent=2))
            typer.echo("---")
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    finally:
        session.close()


@vendor_cli.command("show")
def vendor_show(
    vendor_id: int = typer.Argument(..., help="厂商 ID"),
) -> None:
    """
    显示指定厂商的详细信息。

    示例：
        python -m src.modules.m4_config_mgr.cli vendor show 1
    """
    session = get_db_session()
    try:
        vendor = VendorCRUD.get_vendor(session, vendor_id)
        if vendor is None:
            typer.echo(f"错误：未找到 ID 为 {vendor_id} 的厂商", err=True)
            raise typer.Exit(1)
        typer.echo(json.dumps(vendor.to_dict(), ensure_ascii=False, indent=2))
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    finally:
        session.close()


@vendor_cli.command("update")
def vendor_update(
    vendor_id: int = typer.Argument(..., help="厂商 ID"),
    name: Optional[str] = typer.Option(None, "--name", "-n", help="厂商名称"),
    system_type: Optional[str] = typer.Option(None, "--type", "-t", help="系统类型"),
    tier: Optional[str] = typer.Option(None, "--tier", help="厂商分级（A/B/C）"),
    contact: Optional[str] = typer.Option(None, "--contact", "-c", help="联系人"),
    email: Optional[str] = typer.Option(None, "--email", "-e", help="联系邮箱"),
    contract_status: Optional[str] = typer.Option(None, "--status", "-s", help="合同状态"),
) -> None:
    """
    更新厂商信息。

    示例：
        python -m src.modules.m4_config_mgr.cli vendor update 1 --tier A --status active
    """
    from src.modules.m4_config_mgr.vendor_crud import VendorUpdateSchema

    session = get_db_session()
    try:
        if tier is not None and tier not in VALID_TIERS:
            typer.echo(f"错误：无效的 tier '{tier}'，必须是 A/B/C 之一", err=True)
            raise typer.Exit(1)

        if contract_status is not None and contract_status not in VALID_CONTRACT_STATUSES:
            typer.echo(f"错误：无效的 contract_status '{contract_status}'", err=True)
            raise typer.Exit(1)

        updates = VendorUpdateSchema(
            name=name,
            system_type=system_type,
            tier=tier,
            contact=contact,
            contact_email=email,
            contract_status=contract_status,
        )
        vendor = VendorCRUD.update_vendor(session, vendor_id, updates)
        if vendor is None:
            typer.echo(f"错误：未找到 ID 为 {vendor_id} 的厂商", err=True)
            raise typer.Exit(1)
        typer.echo(f"厂商已更新：")
        typer.echo(json.dumps(vendor.to_dict(), ensure_ascii=False, indent=2))
    except ValueError as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    finally:
        session.close()


@vendor_cli.command("delete")
def vendor_delete(
    vendor_id: int = typer.Argument(..., help="厂商 ID"),
) -> None:
    """
    删除厂商。

    示例：
        python -m src.modules.m4_config_mgr.cli vendor delete 1
    """
    session = get_db_session()
    try:
        result = VendorCRUD.delete_vendor(session, vendor_id)
        if not result:
            typer.echo(f"错误：未找到 ID 为 {vendor_id} 的厂商", err=True)
            raise typer.Exit(1)
        typer.echo(f"厂商 ID {vendor_id} 已删除")
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    finally:
        session.close()


# ---------------------------------------------------------------------------
# sbom 子命令
# ---------------------------------------------------------------------------
sbom_cli = typer.Typer(help="SBOM 记录台账管理命令")
cli.add_typer(sbom_cli, name="sbom")


@sbom_cli.command("list")
def sbom_list(
    vendor_id: int = typer.Option(..., "--vendor", "-v", help="厂商 ID"),
    limit: int = typer.Option(100, "--limit", "-l", help="返回数量上限"),
) -> None:
    """
    列出指定厂商的 SBOM 记录。

    示例：
        python -m src.modules.m4_config_mgr.cli sbom list --vendor 1
    """
    session = get_db_session()
    try:
        records = SBOMRecordCRUD.list_by_vendor(session, vendor_id, limit=limit)
        if not records:
            typer.echo(f"厂商 ID {vendor_id} 没有 SBOM 记录")
            return
        for r in records:
            typer.echo(json.dumps(r.to_dict(), ensure_ascii=False, indent=2))
            typer.echo("---")
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    finally:
        session.close()


@sbom_cli.command("latest")
def sbom_latest(
    vendor_id: int = typer.Option(..., "--vendor", "-v", help="厂商 ID"),
) -> None:
    """
    获取指定厂商的最新 SBOM 记录。

    示例：
        python -m src.modules.m4_config_mgr.cli sbom latest --vendor 1
    """
    session = get_db_session()
    try:
        record = SBOMRecordCRUD.get_latest_by_vendor(session, vendor_id)
        if record is None:
            typer.echo(f"厂商 ID {vendor_id} 没有 SBOM 记录")
            return
        typer.echo(json.dumps(record.to_dict(), ensure_ascii=False, indent=2))
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    finally:
        session.close()


@sbom_cli.command("show")
def sbom_show(
    record_id: int = typer.Argument(..., help="SBOM 记录 ID"),
) -> None:
    """
    显示指定 SBOM 记录的详细信息。

    示例：
        python -m src.modules.m4_config_mgr.cli sbom show 1
    """
    session = get_db_session()
    try:
        record = SBOMRecordCRUD.get_record(session, record_id)
        if record is None:
            typer.echo(f"错误：未找到 ID 为 {record_id} 的 SBOM 记录", err=True)
            raise typer.Exit(1)
        typer.echo(json.dumps(record.to_dict(), ensure_ascii=False, indent=2))
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    finally:
        session.close()


@sbom_cli.command("diff")
def sbom_diff(
    record_id_a: int = typer.Argument(..., help="SBOM 记录 A 的 ID"),
    record_id_b: int = typer.Argument(..., help="SBOM 记录 B 的 ID"),
) -> None:
    """
    对比两个 SBOM 记录的差异。

    示例：
        python -m src.modules.m4_config_mgr.cli sbom diff 1 2
    """
    session = get_db_session()
    try:
        diff_report = SBOMRecordCRUD.compare_sbom_versions(session, record_id_a, record_id_b)
        if diff_report is None:
            typer.echo(f"错误：未找到指定的 SBOM 记录", err=True)
            raise typer.Exit(1)
        typer.echo(json.dumps(diff_report.to_dict(), ensure_ascii=False, indent=2))
    except Exception as e:
        typer.echo(f"错误：{str(e)}", err=True)
        raise typer.Exit(1)
    finally:
        session.close()


if __name__ == "__main__":
    cli()