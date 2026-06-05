"""集成测试：API 文档端点（/docs, /redoc, /openapi.json）。"""

import json

import pytest
from fastapi.testclient import TestClient

from src.main import create_app


@pytest.fixture
def client():
    app = create_app()
    return TestClient(app)


def test_docs_returns_200(client):
    """验证 GET /docs 返回 200（Swagger UI）"""
    response = client.get("/docs")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    body = response.text
    # Swagger UI 包含 swagger-ui-bundle.js
    assert "swagger-ui" in body.lower() or "swagger-ui-bundle" in body


def test_redoc_returns_200(client):
    """验证 GET /redoc 返回 200（ReDoc）"""
    response = client.get("/redoc")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    body = response.text
    # ReDoc 包含 redoc.js
    assert "redoc" in body.lower() or "redoc.standalone" in body


def test_openapi_json_returns_valid_openapi(client):
    """验证 GET /openapi.json 返回有效 OpenAPI 3.0 JSON"""
    response = client.get("/openapi.json")
    assert response.status_code == 200
    assert "application/json" in response.headers["content-type"]

    data = response.json()

    # 验证 OpenAPI 3.0 必需字段
    assert "openapi" in data
    assert data["openapi"].startswith("3.")
    assert "info" in data
    assert "title" in data["info"]
    assert "version" in data["info"]
    assert "paths" in data

    # 验证主要路由存在
    paths = data["paths"]
    # SBOM 解析
    assert "/api/v1/sbom/parse" in paths
    # 合同生成
    assert "/api/v1/contract/generate" in paths
    # 漏洞匹配
    assert "/api/v1/vuln/match" in paths
    # 厂商台账
    assert "/api/v1/vendors" in paths
    # 配置管理
    assert "/api/v1/config/thresholds" in paths

    # 验证 components/schemas 存在（Pydantic 模型自动生成）
    if "components" in data:
        if "schemas" in data["components"]:
            schemas = data["components"]["schemas"]
            # 至少应有一些 schema
            assert len(schemas) > 0


def test_openapi_json_contains_all_api_endpoints(client):
    """验证 /openapi.json 包含所有预期 API 端点的完整路径"""
    response = client.get("/openapi.json")
    data = response.json()
    paths = data.get("paths", {})

    # 健康检查端点（运维端点，豁免认证）
    assert "/health" in paths
    assert "/ready" in paths
    assert "/metrics" in paths

    # SBOM 相关端点
    assert "/api/v1/sbom/parse" in paths
    assert "/api/v1/sbom/records" in paths

    # 合同端点
    assert "/api/v1/contract/generate" in paths

    # 漏洞端点
    assert "/api/v1/vuln/match" in paths

    # 厂商端点
    assert "/api/v1/vendors" in paths

    # 配置端点
    assert "/api/v1/config/thresholds" in paths