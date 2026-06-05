"""
端到端集成测试：漏洞匹配流程

测试完整漏洞匹配流程：
- CLI 调用：python -m src.cli vuln match-vulns
- SBOM + 漏洞库 → 匹配 → 评分排序 → HTML报告
- API 路径：POST /api/v1/vuln/match

验证点：
- HTML报告包含 CVE-2021-44228 条目（log4j）
- 报告按风险评分降序排列
- HTML 无语法错误
- API 返回结构化结果
"""

import json
import os
import tempfile
import pytest
from typer.testing import CliRunner
from fastapi.testclient import TestClient

from src.cli import cli
from src.main import create_app


runner = CliRunner(mix_stderr=False)

# 测试用 API Key（与 .env.example 中的 API_KEY_PLACEHOLDER 一致）
TEST_API_KEY = "change-me-in-production"

# 获取测试数据文件路径
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DATA_DIR = os.path.join(PROJECT_ROOT, "data")
SAMPLE_CYCLONEDX = os.path.join(DATA_DIR, "sample_cyclonedx.json")
SAMPLE_SPDX = os.path.join(DATA_DIR, "sample_spdx.json")
SAMPLE_VULN_DB = os.path.join(DATA_DIR, "sample_vuln_db.json")


@pytest.fixture
def client():
    app = create_app()
    return TestClient(app)


@pytest.fixture
def authenticated_client():
    """返回已认证的 TestClient（带 API Key）"""
    app = create_app()
    client = TestClient(app)
    client.headers["X-API-Key"] = TEST_API_KEY
    return client


class TestVulnMatchCLIFlow:
    """CLI 漏洞匹配流程测试"""

    def test_match_vulns_html_output(self):
        """验证 CLI 生成 HTML 漏洞报告"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "vuln_report.html")
            result = runner.invoke(
                cli,
                [
                    "vuln",
                    "match-vulns",
                    "--sbom",
                    SAMPLE_CYCLONEDX,
                    "--vuln-db",
                    SAMPLE_VULN_DB,
                    "--output",
                    output_path,
                    "--format",
                    "html",
                    "--vendor",
                    "测试厂商",
                    "--system",
                    "HIS",
                ],
            )
            assert result.exit_code == 0, (
                f"exit code: {result.exit_code}\nstderr: {result.stderr}\nstdout: {result.stdout}"
            )
            assert os.path.exists(output_path), f"Output file not found: {output_path}"
            html_content = open(output_path, "r", encoding="utf-8").read()
            assert len(html_content) > 0, "HTML report is empty"

    def test_match_vulns_html_contains_log4j_cve(self):
        """验证 HTML 报告包含 CVE-2021-44228（log4j）条目"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "vuln_report.html")
            result = runner.invoke(
                cli,
                [
                    "vuln",
                    "match-vulns",
                    "--sbom",
                    SAMPLE_CYCLONEDX,
                    "--vuln-db",
                    SAMPLE_VULN_DB,
                    "--output",
                    output_path,
                    "--format",
                    "html",
                ],
            )
            assert result.exit_code == 0
            html_content = open(output_path, "r", encoding="utf-8").read()
            # CVE-2021-44228 是 log4j 漏洞，必须出现在报告中
            assert "CVE-2021-44228" in html_content, (
                "HTML report must contain CVE-2021-44228 (log4j)"
            )
            # log4j-core 是 sample_cyclonedx.json 中的组件名
            assert "log4j-core" in html_content, (
                "HTML report must contain log4j-core component name"
            )

    def test_match_vulns_sorted_by_risk_score(self):
        """验证报告按风险评分降序排列"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "vuln_report.html")
            result = runner.invoke(
                cli,
                [
                    "vuln",
                    "match-vulns",
                    "--sbom",
                    SAMPLE_CYCLONEDX,
                    "--vuln-db",
                    SAMPLE_VULN_DB,
                    "--output",
                    output_path,
                    "--format",
                    "html",
                ],
            )
            assert result.exit_code == 0
            html_content = open(output_path, "r", encoding="utf-8").read()

            # 提取所有风险评分值（查找 class="risk-score" 的 <td> 内容）
            import re
            risk_scores = re.findall(r'class="risk-score">([0-9.]+)</td>', html_content)
            assert len(risk_scores) > 0, "No risk scores found in HTML report"

            # 转换为浮点数验证降序排列
            scores = [float(s) for s in risk_scores]
            for i in range(len(scores) - 1):
                assert scores[i] >= scores[i + 1], (
                    f"Risk scores not sorted descending: {scores}"
                )

    def test_match_vulns_html_no_syntax_errors(self):
        """验证 HTML 无语法错误（BeautifulSoup 解析不报错）"""
        try:
            from bs4 import BeautifulSoup
        except ImportError:
            pytest.skip("beautifulsoup4 not installed, skip HTML validation")

        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "vuln_report.html")
            result = runner.invoke(
                cli,
                [
                    "vuln",
                    "match-vulns",
                    "--sbom",
                    SAMPLE_CYCLONEDX,
                    "--vuln-db",
                    SAMPLE_VULN_DB,
                    "--output",
                    output_path,
                    "--format",
                    "html",
                ],
            )
            assert result.exit_code == 0
            html_content = open(output_path, "r", encoding="utf-8").read()
            # 不抛出异常即通过
            soup = BeautifulSoup(html_content, "html.parser")
            assert soup is not None

    def test_match_vulns_json_output(self):
        """验证 CLI 生成 JSON 格式报告"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "vuln_report.json")
            result = runner.invoke(
                cli,
                [
                    "vuln",
                    "match-vulns",
                    "--sbom",
                    SAMPLE_CYCLONEDX,
                    "--vuln-db",
                    SAMPLE_VULN_DB,
                    "--output",
                    output_path,
                    "--format",
                    "json",
                ],
            )
            assert result.exit_code == 0
            assert os.path.exists(output_path)
            with open(output_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            # JSON 报告应包含 vulnerabilities 列表
            assert "vulnerabilities" in data or "report_type" in data

    def test_match_vulns_verbose_output(self):
        """验证 CLI --verbose 输出详细信息"""
        result = runner.invoke(
            cli,
            [
                "vuln",
                "match-vulns",
                "--sbom",
                SAMPLE_CYCLONEDX,
                "--vuln-db",
                SAMPLE_VULN_DB,
                "--verbose",
            ],
        )
        assert result.exit_code == 0
        # verbose 模式输出漏洞库加载信息
        assert "漏洞库加载" in result.stderr or "匹配" in result.stderr

    def test_match_vulns_summary_counts(self):
        """验证 CLI 输出包含漏洞摘要统计"""
        result = runner.invoke(
            cli,
            [
                "vuln",
                "match-vulns",
                "--sbom",
                SAMPLE_CYCLONEDX,
                "--vuln-db",
                SAMPLE_VULN_DB,
                "--output",
                "/dev/null",
                "--format",
                "html",
            ],
        )
        assert result.exit_code == 0
        # stderr 应包含摘要：总计 / Critical / High / Medium / Low
        assert "总计" in result.stderr
        assert "Critical" in result.stderr or "High" in result.stderr

    def test_match_vulns_nonexistent_sbom(self):
        """验证 SBOM 文件不存在时返回错误"""
        result = runner.invoke(
            cli,
            [
                "vuln",
                "match-vulns",
                "--sbom",
                "/nonexistent/path/sbom.json",
                "--vuln-db",
                SAMPLE_VULN_DB,
            ],
        )
        assert result.exit_code != 0
        assert "不存在" in result.stderr or "not found" in result.stderr.lower()

    def test_match_vulns_nonexistent_vuln_db(self):
        """验证漏洞库文件不存在时返回错误"""
        result = runner.invoke(
            cli,
            [
                "vuln",
                "match-vulns",
                "--sbom",
                SAMPLE_CYCLONEDX,
                "--vuln-db",
                "/nonexistent/path/vuln_db.json",
            ],
        )
        assert result.exit_code != 0
        assert "不存在" in result.stderr or "not found" in result.stderr.lower()


class TestVulnMatchAPIFlow:
    """API 漏洞匹配流程测试"""

    def test_match_vulns_api_json_body(self, authenticated_client):
        """验证 API 使用 JSON body 匹配漏洞"""
        # 读取 SBOM 文件并构造请求
        with open(SAMPLE_CYCLONEDX, "r", encoding="utf-8") as f:
            sbom_data = json.load(f)

        response = authenticated_client.post(
            "/api/v1/vuln/match",
            json={
                "sbom_document": sbom_data,
                "vuln_db_path": SAMPLE_VULN_DB,
                "vendor_name": "测试厂商",
                "system_name": "HIS",
                "report_format": "json",
            },
        )
        assert response.status_code == 200, (
            f"status: {response.status_code}, detail: {response.json()}"
        )
        data = response.json()
        # 验证返回结构
        assert "report" in data
        assert "summary" in data
        assert "total" in data["summary"]
        # log4j 漏洞应被匹配（CVE-2021-44228）
        if isinstance(data["report"], dict) and "vulnerabilities" in data["report"]:
            cve_ids = [v["cve_id"] for v in data["report"]["vulnerabilities"]]
            assert "CVE-2021-44228" in cve_ids, "CVE-2021-44228 (log4j) should be matched"

    def test_match_vulns_api_html_format(self, authenticated_client):
        """验证 API 生成 HTML 格式报告"""
        with open(SAMPLE_CYCLONEDX, "r", encoding="utf-8") as f:
            sbom_data = json.load(f)

        response = authenticated_client.post(
            "/api/v1/vuln/match",
            json={
                "sbom_document": sbom_data,
                "vuln_db_path": SAMPLE_VULN_DB,
                "vendor_name": "测试厂商",
                "system_name": "HIS",
                "report_format": "html",
            },
        )
        assert response.status_code == 200
        data = response.json()
        assert "report" in data
        # HTML 报告应为字符串
        assert isinstance(data["report"], str)
        assert "CVE-2021-44228" in data["report"] or "log4j" in data["report"].lower()

    def test_match_vulns_api_missing_sbom_document(self, authenticated_client):
        """验证 API 缺少 sbom_document 时返回 400"""
        response = authenticated_client.post(
            "/api/v1/vuln/match",
            json={
                "vuln_db_path": SAMPLE_VULN_DB,
            },
        )
        assert response.status_code == 400

    def test_match_vulns_api_missing_vuln_db_path(self, authenticated_client):
        """验证 API 缺少 vuln_db_path 时返回 400"""
        with open(SAMPLE_CYCLONEDX, "r", encoding="utf-8") as f:
            sbom_data = json.load(f)

        response = authenticated_client.post(
            "/api/v1/vuln/match",
            json={
                "sbom_document": sbom_data,
            },
        )
        assert response.status_code == 400

    def test_match_vulns_api_invalid_format(self, authenticated_client):
        """验证 API 无效格式时返回 400"""
        with open(SAMPLE_CYCLONEDX, "r", encoding="utf-8") as f:
            sbom_data = json.load(f)

        response = authenticated_client.post(
            "/api/v1/vuln/match",
            json={
                "sbom_document": sbom_data,
                "vuln_db_path": SAMPLE_VULN_DB,
                "report_format": "xml",  # 无效格式
            },
        )
        assert response.status_code == 400

    def test_match_vulns_api_nonexistent_vuln_db(self, authenticated_client):
        """验证 API 漏洞库文件不存在时返回错误"""
        with open(SAMPLE_CYCLONEDX, "r", encoding="utf-8") as f:
            sbom_data = json.load(f)

        response = authenticated_client.post(
            "/api/v1/vuln/match",
            json={
                "sbom_document": sbom_data,
                "vuln_db_path": "/nonexistent/path/vuln_db.json",
            },
        )
        # 应返回 400（FileNotFoundError 会被捕获）
        assert response.status_code == 400


class TestVulnMatchReportStructure:
    """漏洞报告结构完整性测试"""

    def test_html_report_structure(self):
        """验证 HTML 报告包含所有必填区块"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "vuln_report.html")
            result = runner.invoke(
                cli,
                [
                    "vuln",
                    "match-vulns",
                    "--sbom",
                    SAMPLE_CYCLONEDX,
                    "--vuln-db",
                    SAMPLE_VULN_DB,
                    "--output",
                    output_path,
                    "--format",
                    "html",
                    "--vendor",
                    "测试HIS厂商",
                    "--system",
                    "手麻系统",
                ],
            )
            assert result.exit_code == 0
            html_content = open(output_path, "r", encoding="utf-8").read()

            # 验证报告标题
            assert "漏洞暴露面评估报告" in html_content
            # 验证元数据（厂商、系统名称）
            assert "测试HIS厂商" in html_content
            assert "手麻系统" in html_content
            # 验证摘要卡片
            assert "漏洞总数" in html_content or "summary-cards" in html_content
            # 验证漏洞明细表格
            assert "CVE" in html_content or "cve-id" in html_content
            # 验证页脚（生成时间戳）
            assert "报告生成时间" in html_content or "footer" in html_content

    def test_json_report_structure(self):
        """验证 JSON 报告包含所有必填字段"""
        with tempfile.TemporaryDirectory() as tmpdir:
            output_path = os.path.join(tmpdir, "vuln_report.json")
            result = runner.invoke(
                cli,
                [
                    "vuln",
                    "match-vulns",
                    "--sbom",
                    SAMPLE_CYCLONEDX,
                    "--vuln-db",
                    SAMPLE_VULN_DB,
                    "--output",
                    output_path,
                    "--format",
                    "json",
                ],
            )
            assert result.exit_code == 0
            with open(output_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            # 验证顶层字段
            assert "report_type" in data or "vendor_name" in data
            assert "summary" in data
            # 验证 summary 结构
            assert "total" in data["summary"]
            assert "critical" in data["summary"] or "high" in data["summary"]
            # 验证 vulnerabilities 列表
            if "vulnerabilities" in data:
                vulns = data["vulnerabilities"]
                assert len(vulns) > 0, "Should have at least one matched vulnerability"
                # 验证每条漏洞记录的必要字段
                for v in vulns:
                    assert "cve_id" in v
                    assert "component_name" in v
                    assert "cvss_score" in v
                    assert "severity" in v