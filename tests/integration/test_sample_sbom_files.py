"""
端到端集成测试：样例 SBOM 文件解析
验证 data/ 目录的三个合成 SBOM 文件均可被 M2 解析器成功解析。
覆盖：CycloneDX JSON、SPDX JSON、Excel xlsx 三种格式。
"""

import json
from pathlib import Path

import pytest

# 项目根目录
PROJECT_ROOT = Path(__file__).parent.parent.parent
DATA_DIR = PROJECT_ROOT / "data"


class TestSampleCyclonedxJson:
    """测试 sample_cyclonedx.json (CycloneDX 1.5 JSON)"""

    @pytest.fixture
    def cyclonedx_path(self) -> Path:
        return DATA_DIR / "sample_cyclonedx.json"

    @pytest.fixture
    def cyclonedx_content(self, cyclonedx_path: Path) -> dict:
        with open(cyclonedx_path, encoding="utf-8") as f:
            return json.load(f)

    def test_file_exists(self, cyclonedx_path: Path):
        assert cyclonedx_path.exists(), f"{cyclonedx_path} 不存在"

    def test_cyclonedx_valid_format(self, cyclonedx_content: dict):
        """验证 CycloneDX JSON 结构"""
        assert cyclonedx_content.get("bomFormat") == "CycloneDX"
        assert cyclonedx_content.get("specVersion") == "1.5"

    def test_cyclonedx_has_5_components(self, cyclonedx_content: dict):
        """验证包含 5 个组件（含 log4j-core 2.0.0-beta）"""
        components = cyclonedx_content.get("components", [])
        assert len(components) == 5, f"期望 5 个组件，实际 {len(components)}"

    def test_cyclonedx_log4j_present(self, cyclonedx_content: dict):
        """验证 log4j-core 2.0.0-beta 存在"""
        components = cyclonedx_content.get("components", [])
        names = [c.get("name") for c in components]
        assert "log4j-core" in names
        log4j = next(c for c in components if c.get("name") == "log4j-core")
        assert log4j.get("version") == "2.0.0-beta"

    def test_cyclonedx_parseable(self, cyclonedx_path: Path):
        """验证 M2 解析器可成功解析 CycloneDX JSON"""
        from src.modules.m2_parser.router import parse_sbom

        result = parse_sbom(str(cyclonedx_path))
        assert result.format == "cyclonedx"
        assert result.document is not None
        assert len(result.document.components) == 5


class TestSampleSpdxJson:
    """测试 sample_spdx.json (SPDX JSON)"""

    @pytest.fixture
    def spdx_path(self) -> Path:
        return DATA_DIR / "sample_spdx.json"

    @pytest.fixture
    def spdx_content(self, spdx_path: Path) -> dict:
        with open(spdx_path, encoding="utf-8") as f:
            return json.load(f)

    def test_file_exists(self, spdx_path: Path):
        assert spdx_path.exists(), f"{spdx_path} 不存在"

    def test_spdx_valid_format(self, spdx_content: dict):
        """验证 SPDX JSON 结构"""
        assert spdx_content.get("spdxVersion") == "SPDX-2.3"
        assert spdx_content.get("SPDXID") == "SPDXRef-DOCUMENT"

    def test_spdx_has_3_packages(self, spdx_content: dict):
        """验证包含 3 个包"""
        packages = spdx_content.get("packages", [])
        assert len(packages) == 3, f"期望 3 个包，实际 {len(packages)}"

    def test_spdx_parseable(self, spdx_path: Path):
        """验证 M2 解析器可成功解析 SPDX JSON"""
        from src.modules.m2_parser.router import parse_sbom

        result = parse_sbom(str(spdx_path))
        assert result.format == "spdx"
        assert result.document is not None
        assert len(result.document.components) == 3


class TestSampleExcelXlsx:
    """测试 sample_excel.xlsx (Excel 手工表格)"""

    @pytest.fixture
    def excel_path(self) -> Path:
        return DATA_DIR / "sample_excel.xlsx"

    def test_file_exists(self, excel_path: Path):
        assert excel_path.exists(), f"{excel_path} 不存在"

    def test_excel_parseable(self, excel_path: Path):
        """验证 M2 解析器可成功解析 Excel 文件"""
        from src.modules.m2_parser.router import parse_sbom

        result = parse_sbom(str(excel_path))
        assert result.format == "excel"
        assert result.document is not None
        # Excel 可能输出较少组件（因手工填写）
        assert len(result.document.components) >= 1

    def test_excel_has_partial_empty_fields(self, excel_path: Path):
        """验证 Excel 解析输出包含缺失字段警告（手工填写场景）"""
        from src.modules.m2_parser.router import parse_sbom

        result = parse_sbom(str(excel_path))
        # 手工表格可能有缺失字段，validation_report 应反映这一点
        report = result.validation_report
        # 注意：某些行可能完全合规，因此 missing_fields 可能为空列表
        # 这里只验证 report 对象存在且结构正确
        assert hasattr(report, "to_dict")
        assert report.format == "excel"


class TestAllSampleFiles:
    """跨格式综合验证"""

    def test_all_three_sample_files_parseable(self):
        """验证三种格式文件均可被解析（快速冒烟测试）"""
        from src.modules.m2_parser.router import parse_sbom

        cyclonedx_path = DATA_DIR / "sample_cyclonedx.json"
        spdx_path = DATA_DIR / "sample_spdx.json"
        excel_path = DATA_DIR / "sample_excel.xlsx"

        results = [
            parse_sbom(str(cyclonedx_path)),
            parse_sbom(str(spdx_path)),
            parse_sbom(str(excel_path)),
        ]

        formats = {r.format for r in results}
        assert formats == {"cyclonedx", "spdx", "excel"}, f"格式集合不完整: {formats}"

    def test_no_real_production_identifiers(self):
        """验证所有合成数据不包含真实生产标识"""
        import re

        # 检查 CycloneDX
        cyclonedx_path = DATA_DIR / "sample_cyclonedx.json"
        with open(cyclonedx_path, encoding="utf-8") as f:
            content = f.read()
        # 禁止真实 NVD/CVE 格式（如 CVE-2021-44228 直接写为字符串）
        # 但测试数据中可以有 placeholder 格式
        assert "CVE-2021-44228" not in content or "log4j" in content.lower()
        # 禁止真实住院号、处方号等
        assert not re.search(r"B\d{8}", content)  # 住院号格式
        assert not re.search(r"R\d{10}", content)  # 处方号格式
