"""
告警阈值与配置管理层

提供运行时配置项的 CRUD 操作，支持热更新（无需重启服务）。
配置变更写入审计日志。
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Optional, List, Any

from sqlalchemy.orm import Session

from src.db.models.audit_log import AuditLogDB


# ---------------------------------------------------------------------------
# 配置项定义
# ---------------------------------------------------------------------------

# 可配置项的名称、类型、默认值、取值范围描述
CONFIG_DEFINITIONS = {
    "cvss_critical_threshold": {
        "type": "float",
        "default": 9.0,
        "min": 0.0,
        "max": 10.0,
        "description": "Critical 漏洞阈值（CVSS 加权分数）",
    },
    "cvss_high_threshold": {
        "type": "float",
        "default": 7.0,
        "min": 0.0,
        "max": 10.0,
        "description": "High 漏洞阈值（CVSS 加权分数）",
    },
    "cvss_medium_threshold": {
        "type": "float",
        "default": 4.0,
        "min": 0.0,
        "max": 10.0,
        "description": "Medium 漏洞阈值（CVSS 加权分数）",
    },
    "alert_webhook_url": {
        "type": "string",
        "default": "",
        "min": None,
        "max": 500,
        "description": "告警 Webhook URL（空表示禁用）",
    },
    "alert_enabled": {
        "type": "bool",
        "default": True,
        "description": "是否启用告警",
    },
    "business_impact_weight_a": {
        "type": "float",
        "default": 1.0,
        "min": 0.0,
        "max": 1.0,
        "description": "A级厂商业务影响权重",
    },
    "business_impact_weight_b": {
        "type": "float",
        "default": 0.7,
        "min": 0.0,
        "max": 1.0,
        "description": "B级厂商业务影响权重",
    },
    "business_impact_weight_c": {
        "type": "float",
        "default": 0.4,
        "min": 0.0,
        "max": 1.0,
        "description": "C级厂商业务影响权重",
    },
}

# 配置项元数据表（key -> metadata）
# 使用内存字典作为配置存储，无需额外的数据库表


class ThresholdConfigStore:
    """
    内存配置存储（支持运行时热更新）。

    配置项以 key-value 形式存储，初次访问时从默认值初始化。
    生产环境可替换为 Redis 或数据库持久化存储。
    """

    _store: dict[str, Any] = {}

    @classmethod
    def _init_defaults(cls) -> None:
        """初始化默认配置（惰性）"""
        for key, defn in CONFIG_DEFINITIONS.items():
            if key not in cls._store:
                cls._store[key] = defn["default"]

    @classmethod
    def get(cls, key: str, default: Any = None) -> Any:
        """获取配置项值"""
        cls._init_defaults()
        return cls._store.get(key, default)

    @classmethod
    def set(cls, key: str, value: Any) -> None:
        """设置配置项值"""
        cls._init_defaults()
        cls._store[key] = value

    @classmethod
    def get_all(cls) -> dict[str, Any]:
        """获取所有配置项"""
        cls._init_defaults()
        return dict(cls._store)

    @classmethod
    def get_metadata(cls, key: str) -> Optional[dict]:
        """获取配置项元数据"""
        return CONFIG_DEFINITIONS.get(key)


class ThresholdCRUD:
    """阈值配置 CRUD 操作类"""

    @staticmethod
    def _create_audit_log(
        session: Session,
        action: str,
        entity_type: str = "config",
        entity_id: Optional[str] = None,
        details: Optional[str] = None,
        before_state: Optional[str] = None,
        after_state: Optional[str] = None,
        operator: str = "api",
    ) -> AuditLogDB:
        """创建审计日志记录"""
        log = AuditLogDB(
            task_type="config_management",
            operator=operator,
            action=action,
            entity_type=entity_type,
            entity_id=entity_id,
            details=details,
            before_state=before_state,
            after_state=after_state,
            timestamp=datetime.utcnow(),
        )
        session.add(log)
        return log

    @classmethod
    def get_thresholds(cls) -> dict[str, Any]:
        """
        获取所有阈值配置项（含元数据）。

        Returns:
            包含配置值和元数据的字典
        """
        store = ThresholdConfigStore.get_all()
        result = {}
        for key, defn in CONFIG_DEFINITIONS.items():
            result[key] = {
                "value": store.get(key, defn["default"]),
                "type": defn["type"],
                "default": defn["default"],
                "min": defn.get("min"),
                "max": defn.get("max"),
                "description": defn["description"],
            }
        return result

    @classmethod
    def get_threshold(cls, key: str) -> Optional[dict]:
        """
        获取单个配置项（含元数据）。

        Args:
            key: 配置项名称

        Returns:
            配置项信息或 None（不存在时）
        """
        if key not in CONFIG_DEFINITIONS:
            return None
        defn = CONFIG_DEFINITIONS[key]
        return {
            "value": ThresholdConfigStore.get(key, defn["default"]),
            "type": defn["type"],
            "default": defn["default"],
            "min": defn.get("min"),
            "max": defn.get("max"),
            "description": defn["description"],
        }

    @classmethod
    def _validate_value(cls, key: str, value: Any) -> None:
        """验证配置值合法性"""
        if key not in CONFIG_DEFINITIONS:
            raise ValueError(f"Unknown config key: {key}")
        defn = CONFIG_DEFINITIONS[key]
        vtype = defn["type"]

        if vtype == "float":
            fval = float(value)
            if defn.get("min") is not None and fval < defn["min"]:
                raise ValueError(f"Value {fval} is below minimum {defn['min']}")
            if defn.get("max") is not None and fval > defn["max"]:
                raise ValueError(f"Value {fval} is above maximum {defn['max']}")
        elif vtype == "int":
            ival = int(value)
            if defn.get("min") is not None and ival < defn["min"]:
                raise ValueError(f"Value {ival} is below minimum {defn['min']}")
            if defn.get("max") is not None and ival > defn["max"]:
                raise ValueError(f"Value {ival} is above maximum {defn['max']}")
        elif vtype == "bool":
            if not isinstance(value, bool) and value not in (True, False, "true", "false", "1", "0"):
                raise ValueError(f"Invalid boolean value: {value}")
        elif vtype == "string":
            if defn.get("max") and len(str(value)) > defn["max"]:
                raise ValueError(f"String length exceeds maximum {defn['max']}")

    @classmethod
    def update_threshold(cls, session: Session, key: str, value: Any) -> dict:
        """
        更新单个配置项。

        Args:
            session: 数据库会话
            key: 配置项名称
            value: 新值

        Returns:
            更新后的配置项信息

        Raises:
            ValueError: 配置项不存在或值不合法
        """
        if key not in CONFIG_DEFINITIONS:
            raise ValueError(f"Unknown config key: {key}")

        # 类型转换
        defn = CONFIG_DEFINITIONS[key]
        vtype = defn["type"]
        if vtype == "float":
            value = float(value)
        elif vtype == "int":
            value = int(value)
        elif vtype == "bool":
            if isinstance(value, bool):
                pass
            elif value in ("true", "True", "1"):
                value = True
            else:
                value = False

        # 验证
        cls._validate_value(key, value)

        # 获取旧值
        before_state = ThresholdConfigStore.get(key, defn["default"])

        # 更新
        ThresholdConfigStore.set(key, value)

        # 写入审计日志
        after_state = json.dumps(
            {"key": key, "value": value, "type": vtype}, ensure_ascii=False
        )
        before_str = json.dumps(
            {"key": key, "value": before_state, "type": vtype}, ensure_ascii=False
        )
        cls._create_audit_log(
            session=session,
            action="update_threshold",
            entity_type="config",
            entity_id=key,
            details=f"Updated config '{key}': {before_state} -> {value}",
            before_state=before_str,
            after_state=after_state,
            operator="api",
        )
        session.commit()

        return cls.get_threshold(key)

    @classmethod
    def reset_threshold(cls, session: Session, key: str) -> dict:
        """
        重置单个配置项到默认值。

        Args:
            session: 数据库会话
            key: 配置项名称

        Returns:
            重置后的配置项信息
        """
        if key not in CONFIG_DEFINITIONS:
            raise ValueError(f"Unknown config key: {key}")
        defn = CONFIG_DEFINITIONS[key]
        return cls.update_threshold(session, key, defn["default"])