"""
测试 API 认证中间件

使用无效 API Key 验证返回 401，使用有效 Key 验证放行。
豁免路径（/health、/ready、/metrics、/docs、/openapi.json）无需认证。
"""

from __future__ import annotations

import pytest
from unittest.mock import patch
from fastapi.testclient import TestClient

from src.db.models import VendorDB, SBOMRecordDB, VulnMatchDB, AuditLogDB  # noqa: F401


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def test_app_with_engine(tmp_path):
    """创建使用文件型测试引擎的 FastAPI app（含认证中间件）"""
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
# 豁免路径测试（无需认证即可访问）
# ---------------------------------------------------------------------------

def test_health_exempt(client):
    """验证 /health 豁免认证"""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"


def test_ready_exempt(client):
    """验证 /ready 豁免认证"""
    response = client.get("/ready")
    # 可能返回 503（数据库未初始化），但不是 401
    assert response.status_code in (200, 503)


def test_metrics_exempt(client):
    """验证 /metrics 豁免认证"""
    response = client.get("/metrics")
    assert response.status_code == 200
    # Prometheus 文本格式
    assert "sbom_parsed_total" in response.text


def test_docs_exempt(client):
    """验证 /docs 豁免认证"""
    response = client.get("/docs")
    assert response.status_code == 200


def test_openapi_json_exempt(client):
    """验证 /openapi.json 豁免认证"""
    response = client.get("/openapi.json")
    assert response.status_code == 200
    data = response.json()
    assert "openapi" in data


# ---------------------------------------------------------------------------
# API Key 认证测试
# ---------------------------------------------------------------------------

def test_invalid_api_key_returns_401(client):
    """验证无效 API Key 返回 401"""
    response = client.get(
        "/api/v1/vendors",
        headers={"X-API-Key": "wrong-key"},
    )
    assert response.status_code == 401
    data = response.json()
    assert "error" in data


def test_missing_api_key_returns_401_on_protected_route(client):
    """验证受保护路由无 API Key 时返回 401"""
    response = client.get("/api/v1/vendors")
    assert response.status_code == 401
    data = response.json()
    assert "未认证" in data["detail"] or "请提供有效的 API Key" in data["detail"]


def test_valid_api_key_passes(client):
    """验证有效 API Key 通过认证"""
    # 使用 settings 中的默认 API Key
    response = client.get(
        "/api/v1/vendors",
        headers={"X-API-Key": "change-me-in-production"},
    )
    # 允许 200（成功）或 500（数据库错误），但不是 401
    assert response.status_code != 401


# ---------------------------------------------------------------------------
# JWT Bearer 认证测试（占位实现）
# ---------------------------------------------------------------------------

def test_missing_authorization_header_returns_401(client):
    """验证无 Authorization 头时返回 401"""
    response = client.get("/api/v1/vendors")
    assert response.status_code == 401


def test_non_bearer_authorization_ignored(client):
    """验证非 Bearer 格式的 Authorization 头不触发 JWT 认证"""
    response = client.get(
        "/api/v1/vendors",
        headers={"Authorization": "Basic dXNlcjpwYXNz"},
    )
    # Basic 认证不是 Bearer，认证器不处理，仍需 API Key
    assert response.status_code == 401


def test_placeholder_token_returns_401(client):
    """验证占位 token 'placeholder-token' 返回 401（占位实现拒绝）"""
    response = client.get(
        "/api/v1/vendors",
        headers={"Authorization": "Bearer placeholder-token"},
    )
    assert response.status_code == 401


def test_any_other_token_passes_placeholder(client):
    """验证任意非占位 token（配合无 API Key）可通过 JWT 认证（占位行为）"""
    response = client.get(
        "/api/v1/vendors",
        headers={"Authorization": "Bearer some-arbitrary-token"},
    )
    # 占位实现：非 placeholder-token 均可通过（需无 API Key）
    # API Key 为 None 时，JWT 通过则返回 200（成功）
    # 注：若 /api/v1/vendors 需要数据库，可能返回 500，但认证层面是放行的
    assert response.status_code != 401 or response.status_code == 500


def test_api_key_takes_precedence_over_jwt(client):
    """验证 API Key 优先级高于 JWT（API Key 无效时直接返回，不尝试 JWT）"""
    response = client.get(
        "/api/v1/vendors",
        headers={
            "X-API-Key": "wrong-key",
            "Authorization": "Bearer some-valid-looking-token",
        },
    )
    # API Key 无效，直接返回 401，不检查 JWT
    assert response.status_code == 401