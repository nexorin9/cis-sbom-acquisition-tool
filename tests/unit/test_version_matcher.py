"""M3 漏洞匹配引擎：版本范围匹配算法单元测试"""

import pytest
from src.modules.m3_vuln_matcher.models import (
    AffectedComponent,
    VulnDB,
    VulnRecord,
)
from src.models.sbom import Component
from src.modules.m3_vuln_matcher.version_matcher import (
    is_affected,
    match_components,
)


class TestIsAffected:
    """is_affected 函数测试"""

    def test_log4j_affected_versions(self):
        """CVE-2021-44228: log4j 2.0.0-2.14.1 (含) 均受影响"""
        aff = AffectedComponent(
            name="log4j-core",
            version_start="2.0.0",
            version_end="2.14.1",
            version_start_exclude=False,
            version_end_exclude=False,
        )
        # 受影响版本
        assert is_affected("2.0.0", aff) is True
        assert is_affected("2.14.1", aff) is True
        assert is_affected("2.7.0", aff) is True
        assert is_affected("2.12.0", aff) is True
        # 不受影响版本
        assert is_affected("2.14.2", aff) is False
        assert is_affected("2.15.0", aff) is False
        assert is_affected("1.2.17", aff) is False

    def test_log4j_with_exclude_end(self):
        """version_end_exclude: 排除上界"""
        aff = AffectedComponent(
            name="log4j-core",
            version_start="2.0.0",
            version_end="2.14.1",
            version_start_exclude=False,
            version_end_exclude=True,
        )
        assert is_affected("2.14.0", aff) is True
        assert is_affected("2.14.1", aff) is False  # 排除上界
        assert is_affected("2.14.2", aff) is False

    def test_log4j_with_exclude_start(self):
        """version_start_exclude: 排除下界"""
        aff = AffectedComponent(
            name="log4j-core",
            version_start="2.0.0",
            version_end="2.14.1",
            version_start_exclude=True,
            version_end_exclude=False,
        )
        assert is_affected("2.0.0", aff) is False  # 排除下界
        assert is_affected("2.0.1", aff) is True
        assert is_affected("2.14.1", aff) is True

    def test_single_version_fixed(self):
        """固定版本：== 2.0.0"""
        aff = AffectedComponent(
            name="example",
            version_start="2.0.0",
            version_end="2.0.0",
            version_start_exclude=False,
            version_end_exclude=False,
        )
        assert is_affected("2.0.0", aff) is True
        assert is_affected("2.0.1", aff) is False
        assert is_affected("1.9.9", aff) is False

    def test_lower_bound_only(self):
        """仅有下界：>= 3.0.0"""
        aff = AffectedComponent(
            name="example",
            version_start="3.0.0",
            version_end=None,
            version_start_exclude=False,
            version_end_exclude=False,
        )
        assert is_affected("3.0.0", aff) is True
        assert is_affected("3.5.0", aff) is True
        assert is_affected("4.0.0", aff) is True
        assert is_affected("2.9.9", aff) is False

    def test_upper_bound_only(self):
        """仅有上界：<= 1.0.0"""
        aff = AffectedComponent(
            name="example",
            version_start=None,
            version_end="1.0.0",
            version_start_exclude=False,
            version_end_exclude=False,
        )
        assert is_affected("1.0.0", aff) is True
        assert is_affected("0.9.0", aff) is True
        assert is_affected("1.0.1", aff) is False

    def test_no_bounds_all_versions_affected(self):
        """无边界：所有版本均受影响"""
        aff = AffectedComponent(name="example", version_start=None, version_end=None)
        assert is_affected("0.1.0", aff) is True
        assert is_affected("999.0.0", aff) is True

    def test_prerelease_versions(self):
        """预发布版本：2.0.0-beta、2.0.0-alpha"""
        aff = AffectedComponent(
            name="example",
            version_start="2.0.0",
            version_end="2.14.1",
            version_start_exclude=False,
            version_end_exclude=False,
        )
        # packaging语义：2.0.0-beta < 2.0.0（预发布 < 正式版），故不在 >= 2.0.0 范围内
        assert is_affected("2.0.0-beta", aff) is False
        # 2.14.1-rc1 < 2.14.1（rc1 是预发布，< 正式版），故在范围内
        assert is_affected("2.14.1-rc1", aff) is True
        assert is_affected("1.9.9-beta", aff) is False

    def test_invalid_component_version(self):
        """无法解析的组件版本字符串"""
        aff = AffectedComponent(
            name="example",
            version_start="1.0.0",
            version_end="2.0.0",
        )
        assert is_affected("", aff) is False
        assert is_affected("not-a-version", aff) is False

    def test_invalid_affected_version_range(self):
        """无法解析的影响版本范围"""
        aff = AffectedComponent(
            name="example",
            version_start="invalid",
            version_end="2.0.0",
        )
        assert is_affected("1.5.0", aff) is False


class TestMatchComponents:
    """match_components 函数测试"""

    def _make_vuln_db(self) -> VulnDB:
        """创建含 log4j CVE-2021-44228 的漏洞库"""
        db = VulnDB()
        record = VulnRecord(
            cve_id="CVE-2021-44228",
            title="Apache Log4j2 远程代码执行漏洞",
            cvss_score=10.0,
            affected_components=[
                AffectedComponent(
                    name="log4j-core",
                    version_start="2.0.0",
                    version_end="2.14.1",
                    version_start_exclude=False,
                    version_end_exclude=False,
                )
            ],
            fixed_versions=["2.14.2"],
        )
        db._records["CVE-2021-44228"] = record
        db._reindex_component(record)
        return db

    def test_match_log4j_vulnerable_version(self):
        """匹配 log4j 漏洞：受影响版本"""
        db = self._make_vuln_db()
        components = [Component(name="log4j-core", version="2.14.0")]
        matches = match_components(components, db)
        assert len(matches) == 1
        assert matches[0].cve_id == "CVE-2021-44228"
        assert matches[0].matched_version == "2.14.0"

    def test_match_log4j_safe_version(self):
        """匹配 log4j 漏洞：安全版本"""
        db = self._make_vuln_db()
        components = [Component(name="log4j-core", version="2.14.2")]
        matches = match_components(components, db)
        assert len(matches) == 0

    def test_match_log4j_boundary(self):
        """边界版本：2.14.1（受影响）、2.14.2（不受影响）"""
        db = self._make_vuln_db()
        assert match_components([Component(name="log4j-core", version="2.14.1")], db)
        assert not match_components([Component(name="log4j-core", version="2.14.2")], db)

    def test_match_multiple_components(self):
        """多个组件，其中一个有漏洞"""
        db = self._make_vuln_db()
        components = [
            Component(name="log4j-core", version="2.14.0"),
            Component(name="spring-core", version="5.3.0"),
        ]
        matches = match_components(components, db)
        assert len(matches) == 1
        assert matches[0].component_name == "log4j-core"

    def test_match_no_version_info(self):
        """组件无版本信息：无法匹配"""
        db = self._make_vuln_db()
        components = [Component(name="log4j-core", version=None)]
        matches = match_components(components, db)
        assert len(matches) == 0  # 无版本时返回不匹配

    def test_match_case_insensitive(self):
        """组件名大小写不敏感"""
        db = self._make_vuln_db()
        components = [Component(name="Log4j-Core", version="2.14.0")]
        matches = match_components(components, db)
        assert len(matches) == 1
        assert matches[0].component_name == "Log4j-Core"

    def test_match_multiple_cves_same_component(self):
        """同一组件有多个 CVE"""
        db = VulnDB()
        cve1 = VulnRecord(
            cve_id="CVE-2021-44228",
            title="Log4j RCE",
            cvss_score=10.0,
            affected_components=[
                AffectedComponent(
                    name="log4j-core",
                    version_start="2.0.0",
                    version_end="2.14.1",
                )
            ],
        )
        cve2 = VulnRecord(
            cve_id="CVE-2021-45046",
            title="Log4j DoS",
            cvss_score=9.0,
            affected_components=[
                AffectedComponent(
                    name="log4j-core",
                    version_start="2.0.0",
                    version_end="2.15.0",
                )
            ],
        )
        db.add_records([cve1, cve2])
        components = [Component(name="log4j-core", version="2.14.5")]
        matches = match_components(components, db)
        # 2.14.5 > 2.14.1 → CVE-2021-44228 不匹配（end=2.14.1）
        # 2.14.5 <= 2.15.0 → CVE-2021-45046 匹配（end=2.15.0）
        assert len(matches) == 1
        assert matches[0].cve_id == "CVE-2021-45046"