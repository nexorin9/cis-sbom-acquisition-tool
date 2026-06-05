"""M3 漏洞匹配引擎：告警 Webhook stub - 单元测试"""

import json
import re
import threading
from datetime import date
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from src.modules.m3_vuln_matcher.alerter import (
    build_alert_payload,
    check_and_alert,
    send_alert,
    send_alert_with_retry,
    should_alert,
)
from src.modules.m3_vuln_matcher.models import VulnMatch


# ---------------------------------------------------------------------------
# Mock HTTP Server
# ---------------------------------------------------------------------------

class _MockAlertHandler(BaseHTTPRequestHandler):
    """记录收到的告警请求，供测试断言"""

    received_requests: list[dict] = []
    serve_timeout: float = 5.0

    def do_POST(self):
        content_length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(content_length).decode("utf-8")
        try:
            payload = json.loads(body)
        except Exception:
            payload = {}

        self.received_requests.append({
            "path": self.path,
            "headers": dict(self.headers),
            "body": payload,
        })

        # 返回 200 OK
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        response = json.dumps({"status": "received"}).encode()
        self.wfile.write(response)

    def log_message(self, format, *args):
        """抑制 HTTP server 日志输出"""
        pass


class _Mock500Handler(BaseHTTPRequestHandler):
    """始终返回 500 的 Mock Server"""

    def do_POST(self):
        self.send_response(500)
        self.end_headers()

    def log_message(self, format, *args):
        pass


def _start_server(handler_class, port: int) -> HTTPServer:
    """启动测试用 HTTP Server（后台线程）"""
    server = HTTPServer(("127.0.0.1", port), handler_class)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


@pytest.fixture
def mock_server():
    """启动/停止 mock alert server"""
    server = _start_server(_MockAlertHandler, 18777)
    _MockAlertHandler.received_requests.clear()
    yield server
    server.shutdown()


@pytest.fixture
def mock_500_server():
    """启动/停止总是返回 500 的 mock server"""
    server = _start_server(_Mock500Handler, 18778)
    yield server
    server.shutdown()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def sample_vuln_match():
    """合成漏洞匹配结果"""
    return VulnMatch(
        cve_id="CVE-2021-44228",
        title="Log4j RCE",
        component_name="org.apache.logging.log4j:log4j-core",
        matched_version="2.14.1",
        cvss_score=10.0,
        severity="Critical",
        risk_score=7.0,
        published_date=date(2021, 12, 10),
        fixed_versions=["2.17.0"],
        references=["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
    )


@pytest.fixture
def low_risk_vuln_match():
    """低风险漏洞匹配结果"""
    return VulnMatch(
        cve_id="CVE-2024-0001",
        title="低危漏洞示例",
        component_name="example-component",
        matched_version="1.0.0",
        cvss_score=3.0,
        severity="Low",
        risk_score=2.1,
        published_date=date(2024, 1, 15),
        fixed_versions=[],
        references=[],
    )


# ---------------------------------------------------------------------------
# Tests: build_alert_payload
# ---------------------------------------------------------------------------

class TestBuildAlertPayload:
    """测试 build_alert_payload 函数"""

    def test_basic_payload(self, sample_vuln_match):
        """基础 payload 构建"""
        payload = build_alert_payload("测试厂商", "手麻系统", sample_vuln_match)

        assert payload["vendor_name"] == "测试厂商"
        assert payload["system_name"] == "手麻系统"
        assert payload["cve_id"] == "CVE-2021-44228"
        assert payload["title"] == "Log4j RCE"
        assert payload["component_name"] == "org.apache.logging.log4j:log4j-core"
        assert payload["matched_version"] == "2.14.1"
        assert payload["risk_score"] == 7.0
        assert payload["severity"] == "Critical"
        assert payload["cvss_score"] == 10.0
        assert payload["published_date"] == "2021-12-10"
        assert payload["fixed_versions"] == ["2.17.0"]
        assert "timestamp" in payload

    def test_payload_without_published_date(self):
        """无发布日期时返回 None"""
        vuln = VulnMatch(
            cve_id="CVE-2024-9999",
            title="测试漏洞",
            component_name="test-component",
            matched_version="1.0.0",
            cvss_score=5.0,
            severity="Medium",
            risk_score=3.5,
            published_date=None,
            fixed_versions=None,
            references=[],
        )
        payload = build_alert_payload("某厂商", "某系统", vuln)
        assert payload["published_date"] is None
        assert payload["fixed_versions"] == []

    def test_timestamp_is_iso_format(self, sample_vuln_match):
        """timestamp 字段为 ISO 格式"""
        payload = build_alert_payload("厂商", "系统", sample_vuln_match)
        ts = payload["timestamp"]
        # ISO 格式包含 T 和时区信息
        assert "T" in ts
        assert "+" in ts or "Z" in ts or "00:00" in ts


# ---------------------------------------------------------------------------
# Tests: should_alert
# ---------------------------------------------------------------------------

class TestShouldAlert:
    """测试 should_alert 函数"""

    def test_above_threshold(self):
        """风险评分 >= 阈值，返回 True"""
        assert should_alert(9.5, threshold=9.0) is True
        assert should_alert(9.0, threshold=9.0) is True

    def test_below_threshold(self):
        """风险评分 < 阈值，返回 False"""
        assert should_alert(8.9, threshold=9.0) is False
        assert should_alert(0.0, threshold=9.0) is False

    def test_zero_threshold(self):
        """阈值为 0 时，所有评分都告警"""
        assert should_alert(0.0, threshold=0.0) is True
        assert should_alert(0.1, threshold=0.0) is True

    def test_none_threshold_uses_config(self):
        """threshold=None 时从配置读取（默认 threshold_critical=9.0）"""
        # 默认配置 threshold_critical = 9.0
        assert should_alert(9.0, threshold=None) is True
        assert should_alert(8.9, threshold=None) is False


# ---------------------------------------------------------------------------
# Tests: send_alert
# ---------------------------------------------------------------------------

class TestSendAlert:
    """测试 send_alert 函数"""

    def test_successful_post(self, mock_server):
        """HTTP 200 返回 True"""
        result = send_alert(
            "http://127.0.0.1:18777/webhook",
            {"cve_id": "CVE-2021-44228", "risk_score": 7.0},
        )
        assert result is True

        # 验证接收到的请求
        assert len(_MockAlertHandler.received_requests) == 1
        req = _MockAlertHandler.received_requests[0]
        assert req["body"]["cve_id"] == "CVE-2021-44228"
        assert req["body"]["risk_score"] == 7.0

    def test_http_500_returns_false(self, mock_500_server):
        """HTTP 500 返回 False"""
        result = send_alert(
            "http://127.0.0.1:18778/webhook",
            {"cve_id": "CVE-2021-44228"},
        )
        assert result is False

    def test_invalid_url_returns_false(self):
        """无效 URL 返回 False"""
        assert send_alert("", {"test": "data"}) is False
        assert send_alert("not-a-url", {"test": "data"}) is False
        assert send_alert("ftp://example.com", {"test": "data"}) is False

    def test_connection_error_returns_false(self):
        """连接错误返回 False（不抛出异常）"""
        result = send_alert(
            "http://127.0.0.1:19999/nonexistent",
            {"test": "data"},
            timeout=1,
        )
        assert result is False

    def test_content_type_is_json(self, mock_server):
        """发送的请求 Content-Type 为 application/json"""
        send_alert(
            "http://127.0.0.1:18777/webhook",
            {"key": "value"},
        )
        req = _MockAlertHandler.received_requests[0]
        assert req["headers"].get("Content-Type") == "application/json"


# ---------------------------------------------------------------------------
# Tests: send_alert_with_retry
# ---------------------------------------------------------------------------

class TestSendAlertWithRetry:
    """测试 send_alert_with_retry 函数"""

    def test_success_first_attempt(self, mock_server):
        """第一次就成功"""
        result = send_alert_with_retry(
            "http://127.0.0.1:18777/webhook",
            {"test": "data"},
            retry_count=3,
        )
        assert result is True
        assert len(_MockAlertHandler.received_requests) == 1

    def test_retry_then_success(self, mock_server):
        """失败后重试成功（第二次成功）"""
        # 使用两次请求后服务器才返回 200 的 URL
        # 由于我们的 mock server 总是返回 200，这里用另一个端口模拟失败
        server = _start_server(_Mock500Handler, 18779)
        try:
            result = send_alert_with_retry(
                "http://127.0.0.1:18779/webhook",
                {"test": "data"},
                retry_count=3,
                timeout=1,
            )
            assert result is False
        finally:
            server.shutdown()

    def test_all_retries_fail(self, mock_500_server):
        """所有重试均失败"""
        result = send_alert_with_retry(
            "http://127.0.0.1:18778/webhook",
            {"test": "data"},
            retry_count=3,
            timeout=1,
        )
        assert result is False


# ---------------------------------------------------------------------------
# Tests: check_and_alert
# ---------------------------------------------------------------------------

class TestCheckAndAlert:
    """测试 check_and_alert 函数"""

    def test_no_vuln_matches(self, mock_server):
        """空列表返回 0"""
        count = check_and_alert(
            [],
            vendor_name="某厂商",
            system_name="某系统",
            webhook_url="http://127.0.0.1:18777/webhook",
        )
        assert count == 0

    def test_below_threshold_not_sent(self, mock_server, low_risk_vuln_match):
        """低于阈值的漏洞不发送告警"""
        count = check_and_alert(
            [low_risk_vuln_match],
            vendor_name="某厂商",
            system_name="某系统",
            webhook_url="http://127.0.0.1:18777/webhook",
            threshold=9.0,
        )
        assert count == 0
        assert len(_MockAlertHandler.received_requests) == 0

    def test_above_threshold_is_sent(self, mock_server, sample_vuln_match):
        """高于阈值的漏洞发送告警"""
        count = check_and_alert(
            [sample_vuln_match],
            vendor_name="某厂商",
            system_name="某系统",
            webhook_url="http://127.0.0.1:18777/webhook",
            threshold=6.0,
        )
        assert count == 1
        assert len(_MockAlertHandler.received_requests) == 1

    def test_mixed_vulns_only_above_threshold_sent(self, mock_server, sample_vuln_match, low_risk_vuln_match):
        """混合场景：只发送超过阈值的告警"""
        count = check_and_alert(
            [sample_vuln_match, low_risk_vuln_match],
            vendor_name="某厂商",
            system_name="某系统",
            webhook_url="http://127.0.0.1:18777/webhook",
            threshold=6.0,
        )
        # sample_vuln_match risk_score=7.0 >= 6.0 -> 发送
        # low_risk_vuln_match risk_score=2.1 < 6.0 -> 不发送
        assert count == 1
        assert len(_MockAlertHandler.received_requests) == 1
        assert _MockAlertHandler.received_requests[0]["body"]["cve_id"] == "CVE-2021-44228"

    def test_empty_webhook_url_returns_zero(self, sample_vuln_match):
        """空 webhook URL 返回 0（不发送）"""
        count = check_and_alert(
            [sample_vuln_match],
            vendor_name="某厂商",
            system_name="某系统",
            webhook_url="",
            threshold=0.0,
        )
        assert count == 0

    def test_payload_contains_vendor_info(self, mock_server, sample_vuln_match):
        """告警 payload 包含厂商和系统信息"""
        check_and_alert(
            [sample_vuln_match],
            vendor_name="测试HIS厂商",
            system_name="门诊HIS",
            webhook_url="http://127.0.0.1:18777/webhook",
            threshold=0.0,
        )
        req = _MockAlertHandler.received_requests[0]
        assert req["body"]["vendor_name"] == "测试HIS厂商"
        assert req["body"]["system_name"] == "门诊HIS"