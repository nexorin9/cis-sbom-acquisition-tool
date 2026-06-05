"""
M4 配置管理层 CLI 命令测试

测试 config、vendor、sbom 三个子命令组。
"""

import json
import pytest
from typer.testing import CliRunner

from src.modules.m4_config_mgr.cli import cli
from src.db.database import get_engine, get_session, init_database, drop_all_tables
from src.modules.m4_config_mgr.threshold_crud import ThresholdConfigStore


def extract_json(output: str) -> str:
    """从 CLI 输出中提取 JSON 部分（跳过前缀文本）"""
    # 找到第一个 { 字符的位置
    idx = output.find("{")
    if idx == -1:
        return output
    return output[idx:]


@pytest.fixture(autouse=True)
def clean_db():
    """每个测试前后清理数据库"""
    engine = get_engine()
    init_database(engine)
    drop_all_tables(engine)
    init_database(engine)
    # 重置配置存储
    ThresholdConfigStore._store = {}
    yield
    drop_all_tables(engine)
    ThresholdConfigStore._store = {}


@pytest.fixture
def runner():
    """Typer CLI Runner"""
    return CliRunner()


class TestConfigShow:
    """config show 命令测试"""

    def test_config_show_all(self, runner):
        """显示所有配置项"""
        result = runner.invoke(cli, ["config", "show"])
        assert result.exit_code == 0
        data = json.loads(extract_json(result.output))
        assert "cvss_critical_threshold" in data
        assert data["cvss_critical_threshold"]["value"] == 9.0
        assert data["cvss_critical_threshold"]["type"] == "float"

    def test_config_show_single_key(self, runner):
        """显示单个配置项"""
        result = runner.invoke(cli, ["config", "show", "--key", "cvss_critical_threshold"])
        assert result.exit_code == 0
        data = json.loads(extract_json(result.output))
        assert data["value"] == 9.0

    def test_config_show_unknown_key(self, runner):
        """显示未知配置项"""
        result = runner.invoke(cli, ["config", "show", "--key", "unknown_key"])
        assert result.exit_code == 1
        assert "未知配置项" in result.output


class TestConfigUpdate:
    """config update 命令测试"""

    def test_config_update_float(self, runner):
        """更新浮点配置项"""
        result = runner.invoke(cli, ["config", "update", "cvss_critical_threshold", "9.5"])
        assert result.exit_code == 0
        data = json.loads(extract_json(result.output))
        assert data["value"] == 9.5

    def test_config_update_bool(self, runner):
        """更新布尔配置项"""
        result = runner.invoke(cli, ["config", "update", "alert_enabled", "false"])
        assert result.exit_code == 0
        data = json.loads(extract_json(result.output))
        assert data["value"] is False

    def test_config_update_string(self, runner):
        """更新字符串配置项"""
        result = runner.invoke(cli, ["config", "update", "alert_webhook_url", "https://example.com/webhook"])
        assert result.exit_code == 0
        data = json.loads(extract_json(result.output))
        assert data["value"] == "https://example.com/webhook"

    def test_config_update_invalid_key(self, runner):
        """更新未知配置项"""
        result = runner.invoke(cli, ["config", "update", "unknown_key", "value"])
        assert result.exit_code == 1

    def test_config_update_out_of_range(self, runner):
        """更新超出范围的配置值"""
        result = runner.invoke(cli, ["config", "update", "cvss_critical_threshold", "15.0"])
        assert result.exit_code == 1


class TestConfigReset:
    """config reset 命令测试"""

    def test_config_reset(self, runner):
        """重置配置项到默认值"""
        # 先更新
        runner.invoke(cli, ["config", "update", "cvss_critical_threshold", "8.0"])
        # 再重置
        result = runner.invoke(cli, ["config", "reset", "cvss_critical_threshold"])
        assert result.exit_code == 0
        data = json.loads(extract_json(result.output))
        assert data["value"] == 9.0  # 回到默认值


class TestVendorAdd:
    """vendor add 命令测试"""

    def test_vendor_add_basic(self, runner):
        """添加基本厂商信息"""
        result = runner.invoke(cli, ["vendor", "add", "测试厂商", "his", "A"])
        assert result.exit_code == 0
        data = json.loads(extract_json(result.output))
        assert data["name"] == "测试厂商"
        assert data["system_type"] == "his"
        assert data["tier"] == "A"
        assert data["id"] == 1

    def test_vendor_add_with_contact(self, runner):
        """添加厂商带联系信息"""
        result = runner.invoke(
            cli,
            ["vendor", "add", "测试厂商2", "emr", "B", "--contact", "张工", "--email", "zhang@example.com"],
        )
        assert result.exit_code == 0
        data = json.loads(extract_json(result.output))
        assert data["contact"] == "张工"
        assert data["contact_email"] == "zhang@example.com"

    def test_vendor_add_invalid_tier(self, runner):
        """添加无效 tier 的厂商"""
        result = runner.invoke(cli, ["vendor", "add", "测试厂商", "his", "X"])
        assert result.exit_code == 1
        assert "无效的 tier" in result.output


class TestVendorList:
    """vendor list 命令测试"""

    def test_vendor_list_empty(self, runner):
        """列出空厂商列表"""
        result = runner.invoke(cli, ["vendor", "list"])
        assert result.exit_code == 0
        assert "没有找到厂商记录" in result.output

    def test_vendor_list_with_data(self, runner):
        """列出已有厂商"""
        runner.invoke(cli, ["vendor", "add", "厂商1", "his", "A"])
        runner.invoke(cli, ["vendor", "add", "厂商2", "emr", "B"])
        result = runner.invoke(cli, ["vendor", "list"])
        assert result.exit_code == 0
        assert "厂商1" in result.output
        assert "厂商2" in result.output

    def test_vendor_list_filter_by_tier(self, runner):
        """按 tier 过滤厂商"""
        runner.invoke(cli, ["vendor", "add", "厂商A", "his", "A"])
        runner.invoke(cli, ["vendor", "add", "厂商B", "emr", "B"])
        result = runner.invoke(cli, ["vendor", "list", "--tier", "A"])
        assert result.exit_code == 0
        assert "厂商A" in result.output
        assert "厂商B" not in result.output


class TestVendorShow:
    """vendor show 命令测试"""

    def test_vendor_show_found(self, runner):
        """显示已存在的厂商"""
        runner.invoke(cli, ["vendor", "add", "测试厂商", "his", "A"])
        result = runner.invoke(cli, ["vendor", "show", "1"])
        assert result.exit_code == 0
        data = json.loads(extract_json(result.output))
        assert data["name"] == "测试厂商"

    def test_vendor_show_not_found(self, runner):
        """显示不存在的厂商"""
        result = runner.invoke(cli, ["vendor", "show", "999"])
        assert result.exit_code == 1
        assert "未找到" in result.output


class TestVendorUpdate:
    """vendor update 命令测试"""

    def test_vendor_update_tier(self, runner):
        """更新厂商 tier"""
        runner.invoke(cli, ["vendor", "add", "测试厂商", "his", "C"])
        result = runner.invoke(cli, ["vendor", "update", "1", "--tier", "A"])
        assert result.exit_code == 0
        data = json.loads(extract_json(result.output))
        assert data["tier"] == "A"

    def test_vendor_update_status(self, runner):
        """更新合同状态"""
        runner.invoke(cli, ["vendor", "add", "测试厂商", "his", "A"])
        result = runner.invoke(cli, ["vendor", "update", "1", "--status", "active"])
        assert result.exit_code == 0
        data = json.loads(extract_json(result.output))
        assert data["contract_status"] == "active"


class TestVendorDelete:
    """vendor delete 命令测试"""

    def test_vendor_delete(self, runner):
        """删除厂商"""
        runner.invoke(cli, ["vendor", "add", "测试厂商", "his", "A"])
        result = runner.invoke(cli, ["vendor", "delete", "1"])
        assert result.exit_code == 0
        assert "已删除" in result.output

    def test_vendor_delete_not_found(self, runner):
        """删除不存在的厂商"""
        result = runner.invoke(cli, ["vendor", "delete", "999"])
        assert result.exit_code == 1


class TestSbomList:
    """sbom list 命令测试"""

    def test_sbom_list_empty(self, runner):
        """列出空的 SBOM 列表"""
        runner.invoke(cli, ["vendor", "add", "测试厂商", "his", "A"])
        result = runner.invoke(cli, ["sbom", "list", "--vendor", "1"])
        assert result.exit_code == 0
        assert "没有 SBOM 记录" in result.output


class TestSbomLatest:
    """sbom latest 命令测试"""

    def test_sbom_latest_empty(self, runner):
        """获取最新 SBOM（空）"""
        runner.invoke(cli, ["vendor", "add", "测试厂商", "his", "A"])
        result = runner.invoke(cli, ["sbom", "latest", "--vendor", "1"])
        assert result.exit_code == 0
        assert "没有 SBOM 记录" in result.output


class TestSbomShow:
    """sbom show 命令测试"""

    def test_sbom_show_not_found(self, runner):
        """显示不存在的 SBOM 记录"""
        result = runner.invoke(cli, ["sbom", "show", "999"])
        assert result.exit_code == 1
        assert "未找到" in result.output


class TestSbomDiff:
    """sbom diff 命令测试"""

    def test_sbom_diff_not_found(self, runner):
        """对比不存在的 SBOM 记录"""
        result = runner.invoke(cli, ["sbom", "diff", "1", "2"])
        assert result.exit_code == 1
        assert "未找到" in result.output


class TestCliHelp:
    """CLI 帮助测试"""

    def test_main_help(self, runner):
        """主帮助信息"""
        result = runner.invoke(cli, ["--help"])
        assert result.exit_code == 0
        assert "M4 配置管理" in result.output

    def test_config_help(self, runner):
        """config 子命令帮助"""
        result = runner.invoke(cli, ["config", "--help"])
        assert result.exit_code == 0

    def test_vendor_help(self, runner):
        """vendor 子命令帮助"""
        result = runner.invoke(cli, ["vendor", "--help"])
        assert result.exit_code == 0

    def test_sbom_help(self, runner):
        """sbom 子命令帮助"""
        result = runner.invoke(cli, ["sbom", "--help"])
        assert result.exit_code == 0