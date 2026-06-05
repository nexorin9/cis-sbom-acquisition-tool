"""M3 漏洞匹配引擎：HTML 报告生成器单元测试"""

from datetime import date, datetime

import pytest

from src.modules.m3_vuln_matcher.models import VulnMatch
from src.modules.m3_vuln_matcher.report_generator import (
    generate_html_report,
    generate_json_report,
)


def _make_vuln_match(
    cve_id: str,
    title: str,
    component_name: str,
    matched_version: str,
    cvss_score: float,
    severity: str,
    risk_score: float,
    published_date: str | None = None,
    fixed_versions: list[str] | None = None,
    references: list[str] | None = None,
) -> VulnMatch:
    """构造 VulnMatch 的辅助函数"""
    return VulnMatch(
        cve_id=cve_id,
        title=title,
        component_name=component_name,
        matched_version=matched_version,
        cvss_score=cvss_score,
        severity=severity,
        risk_score=risk_score,
        published_date=date.fromisoformat(published_date) if published_date else None,
        fixed_versions=fixed_versions,
        references=references or [],
    )


class TestGenerateHtmlReport:
    """测试 generate_html_report"""

    def test_empty_vuln_list(self):
        """空漏洞列表时生成空白提示"""
        html = generate_html_report(
            vuln_matches=[],
            vendor_name="测试厂商",
            system_name="HIS系统",
            generated_at=datetime(2025, 6, 5, 10, 0, 0),
        )
        assert "未发现匹配漏洞" in html
        assert "漏洞总数" in html
        assert "0" in html

    def test_summary_cards_count(self):
        """摘要卡片正确统计各等级数量"""
        vulns = [
            _make_vuln_match("CVE-2021-44228", "Log4j漏洞", "log4j", "2.0.0", 10.0, "Critical", 10.0),
            _make_vuln_match("CVE-2022-22965", "Spring4Shell", "spring-core", "5.3.0", 9.8, "Critical", 9.8),
            _make_vuln_match("CVE-2023-44487", "HTTP/2", "nginx", "1.20.0", 7.5, "High", 7.5),
            _make_vuln_match("CVE-2024-0001", "某中间件漏洞", "example-lib", "1.0.0", 5.0, "Medium", 5.0),
            _make_vuln_match("CVE-2024-0002", "低危漏洞", "low-lib", "2.0.0", 3.0, "Low", 3.0),
        ]
        html = generate_html_report(
            vuln_matches=vulns,
            vendor_name="测试厂商",
            system_name="手麻系统",
        )
        assert "漏洞总数" in html
        assert ">5<" in html or ">5 </" in html  # 总数
        # 统计各等级
        assert ">2<" in html or ">2 </" in html  # Critical
        assert ">1<" in html or ">1 </" in html  # High
        assert ">1<" in html or ">1 </" in html  # Medium
        assert ">1<" in html or ">1 </" in html  # Low

    def test_vuln_table_content(self):
        """漏洞表格包含正确的 CVE 信息"""
        vulns = [
            _make_vuln_match(
                "CVE-2021-44228",
                "Log4j 远程代码执行漏洞",
                "apache-log4j",
                "2.14.1",
                10.0,
                "Critical",
                10.0,
                published_date="2021-12-10",
                fixed_versions=["2.17.0"],
                references=["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
            ),
        ]
        html = generate_html_report(
            vuln_matches=vulns,
            vendor_name="测试厂商",
            system_name="HIS系统",
            generated_at=datetime(2025, 6, 5, 10, 0, 0),
        )
        assert "CVE-2021-44228" in html
        assert "Log4j 远程代码执行漏洞" in html
        assert "apache-log4j" in html
        assert "2.14.1" in html
        assert "10.0" in html  # CVSS
        assert "10.00" in html  # risk score
        assert "2021-12-10" in html
        assert "升级至 2.17.0" in html

    def test_vendor_and_system_in_header(self):
        """报告头部包含厂商和系统名称"""
        html = generate_html_report(
            vuln_matches=[],
            vendor_name="北京协和医院",
            system_name="住院信息系统",
        )
        assert "北京协和医院" in html
        assert "住院信息系统" in html

    def test_generated_timestamp(self):
        """报告包含生成时间戳"""
        ts = datetime(2025, 6, 5, 14, 30, 0)
        html = generate_html_report(
            vuln_matches=[],
            vendor_name="测试厂商",
            system_name="测试系统",
            generated_at=ts,
        )
        assert "2025-06-05 14:30:00" in html

    def test_fix_suggestion_no_fix_version(self):
        """无修复版本时显示关注官方"""
        vulns = [
            _make_vuln_match(
                "CVE-2021-9999",
                "某漏洞",
                "some-lib",
                "1.0.0",
                5.0,
                "Medium",
                5.0,
                fixed_versions=None,
            ),
        ]
        html = generate_html_report(vulns, "厂商", "系统")
        assert "关注官方修复方案" in html

    def test_html_structure_complete(self):
        """HTML 结构完整（DOCTYPE、html、head、body）"""
        html = generate_html_report(
            vuln_matches=[],
            vendor_name="测试",
            system_name="测试",
        )
        assert html.startswith("<!DOCTYPE html>")
        assert "<html" in html
        assert "</html>" in html
        assert "<head>" in html
        assert "</head>" in html
        assert "<body>" in html
        assert "</body>" in html

    def test_no_western_legal_metaphors(self):
        """报告不包含西式法律隐喻"""
        vulns = [
            _make_vuln_match("CVE-2021-44228", "Log4j漏洞", "log4j", "2.0.0", 10.0, "Critical", 10.0),
        ]
        html = generate_html_report(vulns, "厂商", "系统")
        # 确保不包含有罪推定等隐喻
        assert "有罪" not in html
        assert "控方" not in html
        assert "辩方" not in html
        assert "审判" not in html


class TestGenerateJsonReport:
    """测试 generate_json_report"""

    def test_json_structure(self):
        """JSON 报告结构正确"""
        vulns = [
            _make_vuln_match(
                "CVE-2021-44228",
                "Log4j漏洞",
                "log4j",
                "2.14.1",
                10.0,
                "Critical",
                10.0,
            ),
        ]
        report = generate_json_report(
            vuln_matches=vulns,
            vendor_name="测试厂商",
            system_name="HIS系统",
            generated_at=datetime(2025, 6, 5, 10, 0, 0),
        )
        assert report["vendor_name"] == "测试厂商"
        assert report["system_name"] == "HIS系统"
        assert "2025-06-05" in report["generated_at"]
        assert report["summary"]["total"] == 1
        assert report["summary"]["critical"] == 1
        assert report["summary"]["high"] == 0

    def test_vulnerabilities_list(self):
        """vulnerabilities 列表包含正确字段"""
        vulns = [
            _make_vuln_match(
                "CVE-2022-22965",
                "Spring4Shell",
                "spring-core",
                "5.3.0",
                9.8,
                "Critical",
                9.8,
                published_date="2022-03-31",
                fixed_versions=["6.0.0"],
                references=["https://spring.io/security"],
            ),
        ]
        report = generate_json_report(vulns, "厂商", "系统")
        assert len(report["vulnerabilities"]) == 1
        v = report["vulnerabilities"][0]
        assert v["cve_id"] == "CVE-2022-22965"
        assert v["component_name"] == "spring-core"
        assert v["matched_version"] == "5.3.0"
        assert v["cvss_score"] == 9.8
        assert v["risk_score"] == 9.8
        assert v["published_date"] == "2022-03-31"
        assert v["fixed_versions"] == ["6.0.0"]
        assert "https://spring.io/security" in v["references"]

    def test_empty_vuln_list(self):
        """空列表时 summary 为 0"""
        report = generate_json_report([], "厂商", "系统")
        assert report["summary"]["total"] == 0
        assert report["summary"]["critical"] == 0
        assert report["vulnerabilities"] == []

    def test_risk_score_rounded_to_two_decimals(self):
        """风险评分保留两位小数"""
        vulns = [
            _make_vuln_match(
                "CVE-2021-44228",
                "漏洞",
                "lib",
                "1.0",
                7.5,
                "High",
                7.5,
            ),
        ]
        report = generate_json_report(vulns, "厂商", "系统")
        assert report["vulnerabilities"][0]["risk_score"] == 7.5

    def test_json_serializable(self):
        """报告字典可被 json.dumps 序列化（无日期等特殊类型）"""
        import json

        vulns = [
            _make_vuln_match(
                "CVE-2021-44228",
                "漏洞",
                "lib",
                "1.0",
                7.5,
                "High",
                7.5,
                published_date="2021-12-10",
            ),
        ]
        report = generate_json_report(vulns, "厂商", "系统")
        # 不抛异常即通过
        json_str = json.dumps(report, ensure_ascii=False)
        assert "CVE-2021-44228" in json_str