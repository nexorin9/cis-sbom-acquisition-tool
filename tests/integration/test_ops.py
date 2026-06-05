"""集成测试：运维端点（health / ready / metrics）。"""

import pytest
from fastapi.testclient import TestClient

from src.main import create_app


@pytest.fixture
def client():
    app = create_app()
    return TestClient(app)


def test_health_returns_200_and_version(client):
    """验证 GET /health 返回 200 和 version 字段"""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "version" in data


def test_ready_returns_200_when_db_and_vuln_db_ok(client):
    """验证 GET /ready 在数据库和漏洞库正常时返回 200"""
    response = client.get("/ready")
    assert response.status_code == 200
    data = response.json()
    assert data["db"] == "ok"
    assert data["vuln_db"] == "ok"


def test_metrics_contains_sbom_parsed_total(client):
    """验证 GET /metrics 包含 sbom_parsed_total 指标"""
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "text/plain" in response.headers["content-type"]
    body = response.text
    assert "sbom_parsed_total" in body
    assert "vuln_matched_total" in body
    assert "alert_sent_total" in body
    assert "api_request_duration_seconds" in body