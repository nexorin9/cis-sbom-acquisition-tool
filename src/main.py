"""
FastAPI 主应用

聚合所有模块路由，注册中间件（请求日志、CORS、错误处理）。
"""

from __future__ import annotations

import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from src.config import get_settings
from src.db.database import get_engine, init_database
from src.middleware.auth import AuthMiddleware


# ---------------------------------------------------------------------------
# 路由聚合（延迟导入避免循环依赖）
# ---------------------------------------------------------------------------

def _register_routers(app: FastAPI) -> None:
    """注册所有业务路由"""
    from src.app.routers import (
        sbom_router,
        contract_router,
        vendor_router,
        sbom_record_router,
    )
    from src.app.routers.config import router as config_router
    from src.app.routers.vuln import router as vuln_router
    from src.app.ops import router as ops_router

    # 运维端点（health / ready / metrics）
    app.include_router(ops_router)

    # SBOM 解析
    app.include_router(sbom_router)

    # 合同生成
    app.include_router(contract_router)

    # 漏洞匹配
    app.include_router(vuln_router)

    # 厂商台账
    app.include_router(vendor_router)

    # SBOM 记录台账
    app.include_router(sbom_record_router)

    # 配置管理
    app.include_router(config_router)


# ---------------------------------------------------------------------------
# 中间件
# ---------------------------------------------------------------------------

async def request_logging_middleware(request: Request, call_next):
    """请求日志中间件：记录 method/path/status_code/response_time"""
    start_time = time.perf_counter()
    response = await call_next(request)
    duration_ms = (time.perf_counter() - start_time) * 1000
    # 仅在非 OPTIONS 时记录（减少噪音）
    if request.method != "OPTIONS":
        print(
            f"[{request.method}] {request.url.path} - {response.status_code} - {duration_ms:.2f}ms"
        )
    # 记录指标
    from src.app.ops import get_metrics_state
    get_metrics_state().record_request(
        request.method, request.url.path, response.status_code, duration_ms / 1000.0
    )
    return response


async def global_exception_handler(request: Request, exc: Exception):
    """全局异常处理器：返回统一错误格式 JSON"""
    return JSONResponse(
        status_code=500,
        content={
            "error": "内部错误",
            "detail": str(exc),
            "path": str(request.url.path),
        },
    )


# ---------------------------------------------------------------------------
# 生命周期
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期：启动时初始化数据库表"""
    # 导入所有模型以确保 Base.metadata 知道所有表
    from src.db.models import VendorDB, SBOMRecordDB, VulnMatchDB, AuditLogDB  # noqa: F401
    # 启动时创建表
    engine = get_engine()
    init_database(engine)
    print("[启动] 数据库表初始化完成")
    yield
    # 关闭时（若需要清理可在这里添加）
    print("[关闭]")


# ---------------------------------------------------------------------------
# FastAPI 应用
# ---------------------------------------------------------------------------

def create_app() -> FastAPI:
    """创建并配置 FastAPI 应用"""
    settings = get_settings()

    app = FastAPI(
        title="CIS SBOM Acquisition Tool",
        description=(
            "医院CIS子系统供应商SBOM采集与漏洞暴露面评估工具。"
            "提供合同条款生成、SBOM解析、漏洞匹配、配置管理等功能。"
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    # 注册请求日志中间件
    app.middleware("http")(request_logging_middleware)

    # 注册全局异常处理器
    app.add_exception_handler(Exception, global_exception_handler)

    # CORS 中间件（允许院内跨域）
    cors_origins = settings.cors_origins
    if cors_origins == "*":
        origins = ["*"]
    else:
        origins = [o.strip() for o in cors_origins.split(",") if o.strip()]

    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # 注册认证中间件
    app.add_middleware(AuthMiddleware)

    # 注册路由
    _register_routers(app)

    return app


# ---------------------------------------------------------------------------
# 应用实例
# ---------------------------------------------------------------------------

app = create_app()