"""
FastAPI 路由：告警阈值与配置管理 API

提供运行时配置项的读取与更新，支持热更新。
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel, Field
from typing import Optional, Any

from src.db.database import get_engine, get_session
from src.modules.m4_config_mgr.threshold_crud import ThresholdCRUD


router = APIRouter(prefix="/api/v1/config", tags=["配置管理"])


def get_db():
    """获取数据库会话的依赖项"""
    engine = get_engine()
    SessionLocal = get_session(engine)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 请求/响应模型
# ---------------------------------------------------------------------------

class ThresholdUpdateRequest(BaseModel):
    """配置项更新请求模型"""
    value: Any = Field(..., description="配置项新值")


class ThresholdItemResponse(BaseModel):
    """单个配置项响应模型"""
    key: str
    value: Any
    type: str
    default: Any
    min: Optional[float] = None
    max: Optional[float] = None
    description: str


class ThresholdListResponse(BaseModel):
    """配置项列表响应模型"""
    thresholds: dict[str, ThresholdItemResponse]


class ConfigUpdateResponse(BaseModel):
    """配置更新响应模型"""
    key: str
    value: Any
    type: str
    default: Any
    min: Optional[float] = None
    max: Optional[float] = None
    description: str
    updated: bool = True


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------

@router.get("/thresholds", response_model=ThresholdListResponse)
def get_thresholds():
    """
    获取所有告警阈值与配置项。

    返回所有可配置项的当前值、类型、默认值、取值范围和描述。
    """
    raw = ThresholdCRUD.get_thresholds()
    thresholds = {}
    for key, info in raw.items():
        thresholds[key] = ThresholdItemResponse(
            key=key,
            value=info["value"],
            type=info["type"],
            default=info["default"],
            min=info.get("min"),
            max=info.get("max"),
            description=info["description"],
        )
    return ThresholdListResponse(thresholds=thresholds)


@router.get("/thresholds/{key}", response_model=ThresholdItemResponse)
def get_threshold(key: str):
    """
    获取单个配置项。

    - **key**: 配置项名称（如 cvss_critical_threshold）
    """
    info = ThresholdCRUD.get_threshold(key)
    if info is None:
        raise HTTPException(status_code=404, detail=f"配置项 '{key}' 不存在")
    return ThresholdItemResponse(
        key=key,
        value=info["value"],
        type=info["type"],
        default=info["default"],
        min=info.get("min"),
        max=info.get("max"),
        description=info["description"],
    )


@router.put("/thresholds/{key}", response_model=ConfigUpdateResponse)
def update_threshold(
    key: str,
    payload: ThresholdUpdateRequest,
    db=Depends(get_db),
):
    """
    更新单个配置项。

    - **key**: 配置项名称
    - **value**: 配置项新值（自动按类型转换）

    配置变更会写入审计日志。
    """
    try:
        updated = ThresholdCRUD.update_threshold(db, key, payload.value)
        return ConfigUpdateResponse(
            key=key,
            value=updated["value"],
            type=updated["type"],
            default=updated["default"],
            min=updated.get("min"),
            max=updated.get("max"),
            description=updated["description"],
            updated=True,
        )
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"内部错误：{str(e)}")


@router.post("/thresholds/{key}/reset", response_model=ConfigUpdateResponse)
def reset_threshold(
    key: str,
    db=Depends(get_db),
):
    """
    重置配置项到默认值。

    - **key**: 配置项名称
    """
    try:
        updated = ThresholdCRUD.reset_threshold(db, key)
        return ConfigUpdateResponse(
            key=key,
            value=updated["value"],
            type=updated["type"],
            default=updated["default"],
            min=updated.get("min"),
            max=updated.get("max"),
            description=updated["description"],
            updated=True,
        )
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"内部错误：{str(e)}")