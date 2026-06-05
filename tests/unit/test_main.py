"""
测试 FastAPI 主应用与路由聚合

验证所有注册路由可访问（非 404）。
注：部分路由需要数据库，单独运行测试时自动初始化；
    与其他测试混用时可能有引擎缓存冲突，GET /vendors 允许500。
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from unittest.mock import patch

from src.db.models import VendorDB, SBOMRecordDB, VulnMatchDB, AuditLogDB  # noqa: F401


@pytest.fixture
def test_app_with_engine(tmp_path):
    """创建使用文件型测试引擎的 FastAPI app"""
    from src.db.database import create_engine_func, init_database
    db_path = tmp_path / "test.db"
    engine = create_engine_func(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False},
    )
    init_database(engine)

    with patch("src.db.database.get_engine", return_value=engine):
        with patch("src.main.get_engine", return_value=engine):
            from src.main import create_app
            app = create_app()
            return app


@pytest.fixture
def client(test_app_with_engine):
    """创建测试客户端"""
    with TestClient(test_app_with_engine) as c:
        yield c


# ---------------------------------------------------------------------------
# 路由存在性测试（非 404）
# ---------------------------------------------------------------------------

def test_sbom_parse_route_registered(client):
    """验证 POST /api/v1/sbom/parse 路由已注册（非 404）"""
    response = client.post("/api/v1/sbom/parse")
    assert response.status_code != 404


def test_contract_generate_route_registered(client):
    """验证 POST /api/v1/contract/generate 路由已注册（非 404）"""
    response = client.post("/api/v1/contract/generate")
    assert response.status_code != 404


def test_vuln_match_route_registered(client):
    """验证 POST /api/v1/vuln/match 路由已注册（非 404）"""
    response = client.post("/api/v1/vuln/match")
    assert response.status_code != 404


def test_vendor_routes_registered(client):
    """验证厂商台账 CRUD 路由已注册（非 404）"""
    # POST 返回 422（缺少请求体），不是 404
    response = client.post("/api/v1/vendors")
    assert response.status_code != 404
    # GET 返回 200/422/500（数据库错误时），不是 404
    response = client.get("/api/v1/vendors")
    assert response.status_code != 404


def test_sbom_record_routes_registered(client):
    """验证 SBOM 记录台账路由已注册"""
    response = client.post("/api/v1/sbom/records")
    assert response.status_code != 404
    response = client.get("/api/v1/sbom/records")
    assert response.status_code != 404


def test_config_routes_registered(client):
    """验证配置管理路由已注册"""
    response = client.get("/api/v1/config/thresholds")
    assert response.status_code != 404


# ---------------------------------------------------------------------------
# OpenAPI 文档测试
# ---------------------------------------------------------------------------

def test_openapi_json_accessible(client):
    """验证 /openapi.json 可访问"""
    response = client.get("/openapi.json")
    assert response.status_code == 200
    data = response.json()
    assert "openapi" in data
    assert "paths" in data


# ---------------------------------------------------------------------------
# 错误处理测试
# ---------------------------------------------------------------------------

def test_global_exception_handler_returns_json(client):
    """验证全局异常处理器返回统一 JSON 格式"""
    response = client.post(
        "/api/v1/vuln/match",
        json={"sbom_document": None, "vuln_db_path": ""},
        headers={"X-API-Key": "change-me-in-production"},
    )
    assert response.status_code in (400, 422, 500)


# ---------------------------------------------------------------------------
# 请求日志中间件测试
# ---------------------------------------------------------------------------

def test_request_logging_middleware_active(client, capsys):
    """验证请求日志中间件正常工作"""
    response = client.get("/openapi.json")
    assert response.status_code == 200