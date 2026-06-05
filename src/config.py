"""配置加载模块。

使用 pydantic-settings + yaml 加载配置，导出 Settings 模型，提供 get_settings() 单例。
"""

import os
from pathlib import Path
from functools import lru_cache
from typing import Optional

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


# ---------------------------------------------------------------------------
# Pydantic 模型（嵌套模型使用 BaseModel，避免读取环境变量）
# ---------------------------------------------------------------------------

class DatabaseSettings(BaseModel):
    """数据库配置"""
    path: str = "data/cis_sbom.db"
    pool_size: int = 1
    timeout: int = 30


class VulnDbSettings(BaseModel):
    """漏洞库配置"""
    path: str = "data/sample_vuln_db.json"
    format_version: str = "cnvd_v1"
    update_interval: int = 0


class VendorTierSettings(BaseModel):
    """厂商分级配置"""
    weight: float
    description: str


class ScoringSettings(BaseModel):
    """评分算法配置"""
    business_impact_weight: float = 0.7
    critical: float = 9.0
    high: float = 7.0
    medium: float = 4.0
    low: float = 0.0
    vendor_tiers: dict[str, VendorTierSettings] = Field(default_factory=dict)


class AlertingSettings(BaseModel):
    """告警配置"""
    enabled: bool = True
    threshold_critical: float = 9.0
    threshold_high: float = 7.0
    retry_count: int = 3
    timeout: int = 10
    webhook_url: Optional[str] = Field(default=None)


class JWTSettings(BaseModel):
    """JWT 配置（占位）"""
    secret: str = "change-me-jwt-secret"
    algorithm: str = "HS256"
    expire_minutes: int = 60


class APISettings(BaseModel):
    """API 配置"""
    api_key: str = "change-me-in-production"
    jwt: JWTSettings = Field(default_factory=JWTSettings)
    max_upload_size_mb: int = 50


class LoggingSettings(BaseModel):
    """日志配置"""
    level: str = "INFO"
    format: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    file: str = ""


class Settings(BaseSettings):
    """全局配置模型"""
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    vuln_db: VulnDbSettings = Field(default_factory=VulnDbSettings)
    scoring: ScoringSettings = Field(default_factory=ScoringSettings)
    alerting: AlertingSettings = Field(default_factory=AlertingSettings)
    api: APISettings = Field(default_factory=APISettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)

    # 直接从环境变量读取的字段（覆盖 yaml）
    database_url: Optional[str] = Field(default=None, validation_alias="DATABASE_URL")
    vuln_db_path: Optional[str] = Field(default=None, validation_alias="VULN_DB_PATH")
    cvss_weight_business: Optional[float] = Field(default=None, validation_alias="CVSS_WEIGHT_BUSINESS")
    webhook_url: Optional[str] = Field(default=None, validation_alias="WEBHOOK_URL")
    api_key_placeholder: Optional[str] = Field(default=None, validation_alias="API_KEY_PLACEHOLDER")
    api_port: int = Field(default=8000, validation_alias="API_PORT")
    log_level: str = Field(default="INFO", validation_alias="LOG_LEVEL")
    cors_origins: str = Field(default="*", validation_alias="CORS_ORIGINS")


# ---------------------------------------------------------------------------
# 加载逻辑
# ---------------------------------------------------------------------------

def _load_yaml_config(config_path: str | None = None) -> dict:
    """从 YAML 文件加载配置字典"""
    if config_path is None:
        config_path = os.environ.get(
            "CONFIG_YAML_PATH",
            str(Path(__file__).parent.parent / "config.yaml")
        )

    path = Path(config_path)
    if not path.exists():
        return {}

    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


@lru_cache(maxsize=1)
def get_settings(config_yaml_path: str | None = None) -> Settings:
    """获取配置单例（缓存）"""
    yaml_config = _load_yaml_config(config_yaml_path)
    return Settings(**yaml_config)


# ---------------------------------------------------------------------------
# 便捷访问
# ---------------------------------------------------------------------------

def get_vendor_tier_weight(tier: str) -> float:
    """根据厂商分级获取业务影响权重"""
    settings = get_settings()
    tier_key = tier.upper()
    if tier_key in settings.scoring.vendor_tiers:
        return settings.scoring.vendor_tiers[tier_key].weight
    return 0.5