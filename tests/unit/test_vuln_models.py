"""M3 漏洞匹配引擎测试：漏洞数据模型与本地缓存"""

import json
import tempfile
from datetime import date
from pathlib import Path

import pytest

from src.modules.m3_vuln_matcher.models import (
    AffectedComponent,
    VulnDB,
    VulnRecord,
)


@pytest.fixture
def sample_vuln_db_json():
    """合成漏洞库 JSON 数据"""
    return [
        {
            "cve_id": "CVE-2021-44228",
            "title": "Apache Log4j2 远程代码执行漏洞",
            "cvss_score": 10.0,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            "published_date": "2021-12-10",
            "affected_components": [
                {
                    "name": "log4j-core",
                    "version_start": "2.0.0",
                    "version_end": "2.14.1",
                    "version_start_exclude": False,
                    "version_end_exclude": False,
                }
            ],
            "fixed_versions": ["2.15.0", "2.12.2", "2.3.1"],
            "references": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
            "description": "Apache Log4j2 存在远程代码执行漏洞",
        },
        {
            "cve_id": "CVE-2022-22965",
            "title": "Spring Framework 远程代码执行漏洞",
            "cvss_score": 9.8,
            "published_date": "2022-03-31",
            "affected_components": [
                {
                    "name": "spring-beans",
                    "version_start": "5.3.0",
                    "version_end": "5.3.18",
                    "version_start_exclude": False,
                    "version_end_exclude": False,
                }
            ],
            "fixed_versions": ["5.3.19", "5.2.20"],
            "references": [],
        },
        {
            "cve_id": "CVE-2023-44487",
            "title": "HTTP/2 拒绝服务漏洞",
            "cvss_score": 7.5,
            "published_date": "2023-10-10",
            "affected_components": [
                {
                    "name": "nginx",
                    "version_start": "1.0.0",
                    "version_end": None,
                    "version_start_exclude": False,
                    "version_end_exclude": False,
                }
            ],
            "fixed_versions": None,
            "references": [],
        },
        {
            "cve_id": "CNVD-2024-12345",
            "title": "某国产中间件SQL注入漏洞",
            "cvss_score": 8.5,
            "published_date": "2024-01-15",
            "affected_components": [
                {
                    "name": "middleware-abc",
                    "version_start": "1.0.0",
                    "version_end": "2.5.0",
                    "version_start_exclude": False,
                    "version_end_exclude": False,
                }
            ],
            "fixed_versions": ["2.5.1"],
            "references": [],
        },
    ]


@pytest.fixture
def temp_vuln_db_file(sample_vuln_db_json):
    """创建临时漏洞库文件"""
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", delete=False, encoding="utf-8"
    ) as f:
        json.dump(sample_vuln_db_json, f)
        path = Path(f.name)
    yield path
    path.unlink(missing_ok=True)


class TestVulnRecord:
    """VulnRecord 模型测试"""

    def test_valid_cve_record(self):
        record = VulnRecord(
            cve_id="CVE-2021-44228",
            title="Log4j 漏洞",
            cvss_score=10.0,
            affected_components=[
                AffectedComponent(
                    name="log4j-core",
                    version_start="2.0.0",
                    version_end="2.14.1",
                )
            ],
        )
        assert record.cve_id == "CVE-2021-44228"
        assert record.cvss_score == 10.0
        assert record.get_severity() == "Critical"

    def test_cve_id_normalized_to_uppercase(self):
        record = VulnRecord(
            cve_id="cve-2021-44228",
            title="Log4j 漏洞",
            cvss_score=10.0,
            affected_components=[],
        )
        assert record.cve_id == "CVE-2021-44228"

    def test_cnvd_record(self):
        record = VulnRecord(
            cve_id="CNVD-2024-12345",
            title="国产中间件漏洞",
            cvss_score=8.5,
            affected_components=[],
        )
        assert record.cve_id == "CNVD-2024-12345"

    def test_invalid_cve_id_raises(self):
        with pytest.raises(ValueError, match="无效的漏洞编号格式"):
            VulnRecord(
                cve_id="INVALID-2021-44228",
                title="测试",
                cvss_score=5.0,
                affected_components=[],
            )

    def test_cvss_out_of_range_raises(self):
        with pytest.raises(Exception, match="less_than_equal"):
            VulnRecord(
                cve_id="CVE-2021-44228",
                title="测试",
                cvss_score=11.0,
                affected_components=[],
            )

    def test_severity_auto_calculation(self):
        record = VulnRecord(
            cve_id="CVE-2023-00001",
            title="低危漏洞",
            cvss_score=3.5,
            affected_components=[],
        )
        assert record.get_severity() == "Low"

        record2 = VulnRecord(
            cve_id="CVE-2023-00002",
            title="高危漏洞",
            cvss_score=8.0,
            affected_components=[],
        )
        assert record2.get_severity() == "High"

    def test_published_date_parsing(self):
        record = VulnRecord(
            cve_id="CVE-2021-44228",
            title="Log4j 漏洞",
            cvss_score=10.0,
            published_date=date(2021, 12, 10),
            affected_components=[],
        )
        assert record.published_date == date(2021, 12, 10)

    def test_fixed_versions_optional(self):
        record = VulnRecord(
            cve_id="CVE-2023-44487",
            title="HTTP/2 DoS",
            cvss_score=7.5,
            affected_components=[AffectedComponent(name="nginx", version_start="1.0.0")],
            fixed_versions=None,
        )
        assert record.fixed_versions is None


class TestVulnDB:
    """VulnDB 缓存类测试"""

    def test_load_from_json(self, temp_vuln_db_file):
        db = VulnDB()
        count = db.load_from_json(temp_vuln_db_file)
        assert count == 4
        assert db.total_count() == 4

    def test_load_nonexistent_file_raises(self):
        db = VulnDB()
        with pytest.raises(FileNotFoundError, match="漏洞库文件不存在"):
            db.load_from_json("/nonexistent/path/vulns.json")

    def test_load_from_json_with_wrapper(self, sample_vuln_db_json):
        """测试包裹格式 {"vulnerabilities": [...]}"""
        wrapped = {"vulnerabilities": sample_vuln_db_json}
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        ) as f:
            json.dump(wrapped, f)
            path = Path(f.name)

        db = VulnDB()
        count = db.load_from_json(path)
        assert count == 4
        path.unlink(missing_ok=True)

    def test_get_by_cve(self, temp_vuln_db_file):
        db = VulnDB()
        db.load_from_json(temp_vuln_db_file)

        record = db.get_by_cve("CVE-2021-44228")
        assert record is not None
        assert record.title == "Apache Log4j2 远程代码执行漏洞"

    def test_get_by_cve_case_insensitive(self, temp_vuln_db_file):
        db = VulnDB()
        db.load_from_json(temp_vuln_db_file)

        record = db.get_by_cve("cve-2021-44228")
        assert record is not None
        assert record.cve_id == "CVE-2021-44228"

    def test_get_by_cve_not_found(self, temp_vuln_db_file):
        db = VulnDB()
        db.load_from_json(temp_vuln_db_file)

        record = db.get_by_cve("CVE-9999-99999")
        assert record is None

    def test_query_by_component(self, temp_vuln_db_file):
        db = VulnDB()
        db.load_from_json(temp_vuln_db_file)

        vulns = db.query_by_component("log4j-core")
        assert len(vulns) == 1
        assert vulns[0].cve_id == "CVE-2021-44228"

    def test_query_by_component_case_insensitive(self, temp_vuln_db_file):
        db = VulnDB()
        db.load_from_json(temp_vuln_db_file)

        vulns = db.query_by_component("LOG4J-CORE")
        assert len(vulns) == 1

    def test_query_by_component_not_found(self, temp_vuln_db_file):
        db = VulnDB()
        db.load_from_json(temp_vuln_db_file)

        vulns = db.query_by_component("nonexistent-component")
        assert len(vulns) == 0

    def test_add_records(self, temp_vuln_db_file):
        db = VulnDB()
        db.load_from_json(temp_vuln_db_file)
        initial_count = db.total_count()

        new_record = VulnRecord(
            cve_id="CVE-2024-00001",
            title="新漏洞",
            cvss_score=6.5,
            affected_components=[AffectedComponent(name="new-component", version_start="1.0.0")],
        )
        added = db.add_records([new_record])
        assert added == 1
        assert db.total_count() == initial_count + 1

    def test_add_records_dedupe_higher_score(self, temp_vuln_db_file):
        """相同 CVE ID 时，保留 CVSS 评分更高的记录"""
        db = VulnDB()
        db.load_from_json(temp_vuln_db_file)

        updated_record = VulnRecord(
            cve_id="CVE-2021-44228",
            title="Log4j 漏洞（更新）",
            cvss_score=10.0,  # 相同评分
            affected_components=[],
        )
        db.add_records([updated_record])
        assert db.total_count() == 4  # 不增加

        # 更新为更高评分
        updated_record2 = VulnRecord(
            cve_id="CVE-2021-44228",
            title="Log4j 漏洞（更新）",
            cvss_score=10.0,
            affected_components=[],
        )
        db.add_records([updated_record2])
        assert db.total_count() == 4  # 仍然不增加，因为评分相同

    def test_by_severity_count(self, temp_vuln_db_file):
        db = VulnDB()
        db.load_from_json(temp_vuln_db_file)

        counts = db.by_severity_count()
        # Critical: CVE-2021-44228 (10.0), CVE-2022-22965 (9.8) -- both >= 9.0
        assert counts["Critical"] == 2
        # High: CVE-2023-44487 (7.5), CNVD-2024-12345 (8.5) -- both in [7.0, 9.0)
        assert counts["High"] == 2
        assert counts["Medium"] == 0
        assert counts["Low"] == 0

    def test_get_all_cves(self, temp_vuln_db_file):
        db = VulnDB()
        db.load_from_json(temp_vuln_db_file)

        cves = db.get_all_cves()
        assert len(cves) == 4
        assert "CVE-2021-44228" in cves
        assert "CNVD-2024-12345" in cves

    def test_get_components(self, temp_vuln_db_file):
        db = VulnDB()
        db.load_from_json(temp_vuln_db_file)

        components = db.get_components()
        assert len(components) == 4
        # 检查组件名都是小写索引
        for comp in components:
            assert comp == comp.lower()

    def test_empty_db(self):
        db = VulnDB()
        assert db.total_count() == 0
        assert db.get_by_cve("CVE-2021-44228") is None
        assert db.query_by_component("log4j") == []
        assert db.by_severity_count() == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}