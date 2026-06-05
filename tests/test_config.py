"""配置加载模块测试"""

import os
import sys
from pathlib import Path

import pytest
import yaml

# 确保项目根目录在 sys.path 中（避免与 site-packages 的 src 冲突）
_project_root = Path(__file__).parent.parent
if str(_project_root) not in sys.path:
    sys.path.insert(0, str(_project_root))

# 直接导入本地模块（绕过 pkg 命名冲突）
import importlib.util
_spec = importlib.util.spec_from_file_location(
    "config_module",
    _project_root / "src" / "config.py"
)
config_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(config_module)

Settings = config_module.Settings
get_settings = config_module.get_settings
get_vendor_tier_weight = config_module.get_vendor_tier_weight
_load_yaml_config = config_module._load_yaml_config
DatabaseSettings = config_module.DatabaseSettings
VulnDbSettings = config_module.VulnDbSettings
ScoringSettings = config_module.ScoringSettings
AlertingSettings = config_module.AlertingSettings
APISettings = config_module.APISettings


class TestLoadYamlConfig:
    """测试 YAML 配置文件加载"""

    def test_load_existing_yaml(self, tmp_path):
        """测试加载存在的 YAML 文件"""
        config_file = tmp_path / "test_config.yaml"
        config_data = {
            "database": {"path": "test.db", "pool_size": 5},
            "scoring": {"business_impact_weight": 0.8},
        }
        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(config_data, f)

        result = _load_yaml_config(str(config_file))

        assert result["database"]["path"] == "test.db"
        assert result["database"]["pool_size"] == 5
        assert result["scoring"]["business_impact_weight"] == 0.8

    def test_load_nonexistent_yaml(self, tmp_path):
        """测试加载不存在的 YAML 文件返回空字典"""
        result = _load_yaml_config(str(tmp_path / "nonexistent.yaml"))
        assert result == {}


class TestSettingsDefaults:
    """测试默认配置值"""

    def test_database_defaults(self):
        """测试数据库默认配置"""
        settings = Settings()
        assert settings.database.path == "data/cis_sbom.db"
        assert settings.database.pool_size == 1
        assert settings.database.timeout == 30

    def test_vuln_db_defaults(self):
        """测试漏洞库默认配置"""
        settings = Settings()
        assert settings.vuln_db.path == "data/sample_vuln_db.json"
        assert settings.vuln_db.format_version == "cnvd_v1"
        assert settings.vuln_db.update_interval == 0

    def test_scoring_defaults(self):
        """测试评分算法默认配置"""
        settings = Settings()
        assert settings.scoring.business_impact_weight == 0.7
        assert settings.scoring.critical == 9.0
        assert settings.scoring.high == 7.0
        assert settings.scoring.medium == 4.0
        assert settings.scoring.low == 0.0

    def test_alerting_defaults(self):
        """测试告警默认配置"""
        settings = Settings()
        assert settings.alerting.enabled is True
        assert settings.alerting.threshold_critical == 9.0
        assert settings.alerting.threshold_high == 7.0
        assert settings.alerting.retry_count == 3
        assert settings.alerting.timeout == 10

    def test_api_defaults(self):
        """测试 API 默认配置"""
        settings = Settings()
        assert settings.api.api_key == "change-me-in-production"
        assert settings.api.jwt.algorithm == "HS256"
        assert settings.api.max_upload_size_mb == 50


class TestSettingsEnvOverride:
    """测试环境变量覆盖"""

    def test_env_override_database_url(self, monkeypatch):
        """测试 DATABASE_URL 环境变量覆盖"""
        monkeypatch.setenv("DATABASE_URL", "sqlite:///env_test.db")
        # 清除缓存以加载新值
        get_settings.cache_clear()
        settings = get_settings()
        assert settings.database_url == "sqlite:///env_test.db"

    def test_env_override_vuln_db_path(self, monkeypatch):
        """测试 VULN_DB_PATH 环境变量覆盖"""
        monkeypatch.setenv("VULN_DB_PATH", "/custom/vuln_db.json")
        get_settings.cache_clear()
        settings = get_settings()
        assert settings.vuln_db_path == "/custom/vuln_db.json"

    def test_env_override_cvss_weight(self, monkeypatch):
        """测试 CVSS_WEIGHT_BUSINESS 环境变量覆盖"""
        monkeypatch.setenv("CVSS_WEIGHT_BUSINESS", "0.9")
        get_settings.cache_clear()
        settings = get_settings()
        assert settings.cvss_weight_business == 0.9


class TestVendorTierWeight:
    """测试厂商分级权重"""

    def test_known_tier_a(self):
        """测试 A 级厂商权重"""
        get_settings.cache_clear()
        weight = get_vendor_tier_weight("A")
        assert weight == 1.0

    def test_known_tier_b(self):
        """测试 B 级厂商权重"""
        get_settings.cache_clear()
        weight = get_vendor_tier_weight("B")
        assert weight == 0.7

    def test_known_tier_c(self):
        """测试 C 级厂商权重"""
        get_settings.cache_clear()
        weight = get_vendor_tier_weight("C")
        assert weight == 0.4

    def test_unknown_tier_default(self):
        """测试未知分级返回中间值"""
        get_settings.cache_clear()
        weight = get_vendor_tier_weight("UNKNOWN")
        assert weight == 0.5


class TestYamlConfigIntegration:
    """测试 YAML 配置与 Settings 集成"""

    def test_full_config_from_yaml(self, tmp_path):
        """测试从 YAML 加载完整配置"""
        config_file = tmp_path / "config.yaml"
        config_data = {
            "database": {"path": "custom/db.sqlite", "pool_size": 3},
            "vuln_db": {"path": "custom/vuln.json", "format_version": "cnvd_v2"},
            "scoring": {
                "business_impact_weight": 0.85,
                "risk_thresholds": {"critical": 9.5, "high": 7.5},
                "vendor_tiers": {
                    "A": {"weight": 1.0, "description": "大型HIS"},
                    "B": {"weight": 0.6, "description": "专科系统"},
                    "C": {"weight": 0.3, "description": "小厂商"},
                },
            },
            "alerting": {"enabled": False, "threshold_critical": 8.0},
        }

        with open(config_file, "w", encoding="utf-8") as f:
            yaml.dump(config_data, f)

        get_settings.cache_clear()
        settings = get_settings(str(config_file))

        assert settings.database.path == "custom/db.sqlite"
        assert settings.database.pool_size == 3
        assert settings.vuln_db.path == "custom/vuln.json"
        assert settings.vuln_db.format_version == "cnvd_v2"
        assert settings.scoring.business_impact_weight == 0.85
        assert settings.alerting.enabled is False
        assert settings.scoring.vendor_tiers["A"].weight == 1.0
        assert settings.scoring.vendor_tiers["B"].weight == 0.6