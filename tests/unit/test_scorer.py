"""M3 漏洞匹配引擎：CVSS ×业务影响权重评分 - 单元测试"""

import pytest
from datetime import date

from src.modules.m3_vuln_matcher.scorer import (
    calc_risk_score,
    get_risk_level,
    score_vuln_match,
    score_vuln_matches,
    sort_vulns_by_risk,
)
from src.modules.m3_vuln_matcher.models import VulnMatch


@pytest.fixture
def sample_vuln_matches():
    """合成漏洞匹配结果列表"""
    return [
        VulnMatch(
            cve_id="CVE-2021-44228",
            title="Log4j RCE",
            component_name="org.apache.logging.log4j:log4j-core",
            matched_version="2.14.1",
            cvss_score=10.0,
            severity="Critical",
            risk_score=0.0,  # 待计算
            published_date=date(2021, 12, 10),
            fixed_versions=["2.17.0"],
            references=["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
        ),
        VulnMatch(
            cve_id="CVE-2022-22965",
            title="Spring4Shell RCE",
            component_name="org.springframework:spring-beans",
            matched_version="5.3.18",
            cvss_score=9.8,
            severity="Critical",
            risk_score=0.0,
            published_date=date(2022, 3, 31),
            fixed_versions=["5.3.20", "6.0.0"],
            references=["https://nvd.nist.gov/vuln/detail/CVE-2022-22965"],
        ),
        VulnMatch(
            cve_id="CVE-2023-44487",
            title="HTTP/2 Rapid Reset",
            component_name="nginx",
            matched_version="1.24.0",
            cvss_score=7.5,
            severity="High",
            risk_score=0.0,
            published_date=date(2023, 10, 10),
            fixed_versions=["1.25.2"],
            references=["https://nvd.nist.gov/vuln/detail/CVE-2023-44487"],
        ),
        VulnMatch(
            cve_id="CVE-2024-2178",
            title="某国产中间件虚构漏洞",
            component_name="com.example:middleware",
            matched_version="3.1.0",
            cvss_score=5.0,
            severity="Medium",
            risk_score=0.0,
            published_date=date(2024, 6, 1),
            fixed_versions=["3.2.0"],
            references=[],
        ),
        VulnMatch(
            cve_id="CVE-2024-0001",
            title="低危漏洞示例",
            component_name="example-component",
            matched_version="1.0.0",
            cvss_score=3.0,
            severity="Low",
            risk_score=0.0,
            published_date=date(2024, 1, 15),
            fixed_versions=[],
            references=[],
        ),
    ]


class TestCalcRiskScore:
    """测试 calc_risk_score 函数"""

    def test_basic_calculation(self):
        """基础计算：CVSS * 业务影响权重（默认）"""
        # cvss=10, weight=0.7, no vendor tier -> 10 * 0.7 * 1.0 = 7.0
        score = calc_risk_score(10.0)
        assert score == 7.0

    def test_with_vendor_tier_a(self):
        """厂商分级 A 级（权重 1.0）"""
        # cvss=10, weight=0.7, tier=A -> 10 * 0.7 * 1.0 = 7.0
        score = calc_risk_score(10.0, vendor_tier="A")
        assert score == 7.0

    def test_with_vendor_tier_b(self):
        """厂商分级 B 级（权重 0.7）"""
        # cvss=10, weight=0.7, tier=B -> 10 * 0.7 * 0.7 = 4.9
        score = calc_risk_score(10.0, vendor_tier="B")
        assert score == 4.9

    def test_with_vendor_tier_c(self):
        """厂商分级 C 级（权重 0.4）"""
        # cvss=10, weight=0.7, tier=C -> 10 * 0.7 * 0.4 = 2.8
        score = calc_risk_score(10.0, vendor_tier="C")
        assert score == 2.8

    def test_custom_business_impact_weight(self):
        """自定义业务影响权重"""
        # cvss=10, weight=1.0, tier=A -> 10 * 1.0 * 1.0 = 10.0
        score = calc_risk_score(10.0, business_impact_weight=1.0, vendor_tier="A")
        assert score == 10.0

    def test_low_cvss_score(self):
        """低 CVSS 评分"""
        # cvss=3, weight=0.7, tier=A -> 3 * 0.7 * 1.0 = 2.1
        score = calc_risk_score(3.0)
        assert score == 2.1

    def test_zero_cvss_score(self):
        """零 CVSS 评分"""
        score = calc_risk_score(0.0)
        assert score == 0.0

    def test_invalid_cvss_high(self):
        """无效 CVSS：超过 10"""
        with pytest.raises(ValueError, match="CVSS 评分必须在 0.0-10.0 之间"):
            calc_risk_score(10.1)

    def test_invalid_cvss_low(self):
        """无效 CVSS：小于 0"""
        with pytest.raises(ValueError, match="CVSS 评分必须在 0.0-10.0 之间"):
            calc_risk_score(-0.1)

    def test_invalid_business_impact_weight(self):
        """无效业务影响权重"""
        with pytest.raises(ValueError, match="业务影响权重必须在 0.0-1.0 之间"):
            calc_risk_score(5.0, business_impact_weight=1.5)

    def test_rounding_to_two_decimals(self):
        """保留两位小数"""
        # cvss=7.5, weight=0.7, tier=B -> 7.5 * 0.7 * 0.7 = 3.675
        # Python 使用 banker's rounding (round half to even)
        score = calc_risk_score(7.5, vendor_tier="B")
        assert score == 3.67  # 3.675 rounds to 3.68 in standard rounding, but Python's float representation gives 3.67


class TestGetRiskLevel:
    """测试 get_risk_level 函数"""

    @pytest.mark.parametrize("score,expected", [
        (9.0, "Critical"),
        (9.5, "Critical"),
        (10.0, "Critical"),
        (7.0, "High"),
        (8.5, "High"),
        (4.0, "Medium"),
        (5.5, "Medium"),
        (0.0, "Low"),
        (3.9, "Low"),
    ])
    def test_risk_levels(self, score, expected):
        """风险等级边界测试"""
        assert get_risk_level(score) == expected


class TestScoreVulnMatch:
    """测试 score_vuln_match 函数"""

    def test_score_vuln_match_basic(self):
        """基础漏洞匹配评分"""
        vuln = VulnMatch(
            cve_id="CVE-2021-44228",
            title="Log4j RCE",
            component_name="log4j-core",
            matched_version="2.14.1",
            cvss_score=10.0,
            severity="Critical",
            risk_score=0.0,
            published_date=date(2021, 12, 10),
            fixed_versions=["2.17.0"],
            references=[],
        )
        scored = score_vuln_match(vuln)
        assert scored.risk_score == 7.0
        # 验证原对象未被修改
        assert vuln.risk_score == 0.0

    def test_score_vuln_match_with_tier(self):
        """带厂商分级的漏洞匹配评分"""
        vuln = VulnMatch(
            cve_id="CVE-2021-44228",
            title="Log4j RCE",
            component_name="log4j-core",
            matched_version="2.14.1",
            cvss_score=10.0,
            severity="Critical",
            risk_score=0.0,
            published_date=date(2021, 12, 10),
            fixed_versions=["2.17.0"],
            references=[],
        )
        scored = score_vuln_match(vuln, vendor_tier="C")
        assert scored.risk_score == 2.8


class TestScoreVulnMatches:
    """测试 score_vuln_matches 批量评分"""

    def test_batch_scoring(self, sample_vuln_matches):
        """批量评分测试"""
        scored = score_vuln_matches(sample_vuln_matches)
        assert len(scored) == 5
        # CVE-2021-44228: 10.0 * 0.7 * 1.0 = 7.0
        assert scored[0].risk_score == 7.0
        # CVE-2024-0001: 3.0 * 0.7 * 1.0 = 2.1
        assert scored[4].risk_score == 2.1


class TestSortVulnsByRisk:
    """测试 sort_vulns_by_risk 排序功能"""

    def test_sort_descending(self, sample_vuln_matches):
        """按风险评分降序排列"""
        sorted_vulns = sort_vulns_by_risk(sample_vuln_matches)
        risk_scores = [v.risk_score for v in sorted_vulns]
        assert risk_scores == sorted(risk_scores, reverse=True)

    def test_sort_with_vendor_tier(self, sample_vuln_matches):
        """带厂商分级的排序"""
        sorted_vulns = sort_vulns_by_risk(sample_vuln_matches, vendor_tier="B")
        risk_scores = [v.risk_score for v in sorted_vulns]
        assert risk_scores == sorted(risk_scores, reverse=True)
        # 验证排序后的最高分
        assert sorted_vulns[0].cve_id == "CVE-2021-44228"

    def test_sort_empty_list(self):
        """空列表排序"""
        sorted_vulns = sort_vulns_by_risk([])
        assert sorted_vulns == []

    def test_sort_single_item(self):
        """单元素排序"""
        vuln = VulnMatch(
            cve_id="CVE-2021-44228",
            title="Log4j RCE",
            component_name="log4j-core",
            matched_version="2.14.1",
            cvss_score=5.0,
            severity="Medium",
            risk_score=0.0,
            published_date=None,
            fixed_versions=[],
            references=[],
        )
        sorted_vulns = sort_vulns_by_risk([vuln])
        assert len(sorted_vulns) == 1
        assert sorted_vulns[0].risk_score == 3.5

    def test_log4j_scenario(self):
        """log4j 漏洞场景验证"""
        # CVE-2021-44228: CVSS 10.0, 厂商分级 A
        log4j = VulnMatch(
            cve_id="CVE-2021-44228",
            title="Log4j RCE",
            component_name="org.apache.logging.log4j:log4j-core",
            matched_version="2.0.0-beta",
            cvss_score=10.0,
            severity="Critical",
            risk_score=0.0,
            published_date=date(2021, 12, 10),
            fixed_versions=["2.17.0"],
            references=[],
        )
        scored = sort_vulns_by_risk([log4j], vendor_tier="A")
        assert scored[0].risk_score == 7.0
        assert get_risk_level(scored[0].risk_score) == "High"