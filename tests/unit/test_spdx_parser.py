"""
单元测试：SPDX 解析器

覆盖正常解析、非法 JSON、非法 Tag:Value、缺失必填字段等边界情况。
"""

import json
import sys
from pathlib import Path

project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

import pytest

from src.modules.m2_parser.spdx_parser import (
    SPDXValidationReport,
    ParseResult,
    parse_spdx_json,
    parse_spdx_tagvalue,
)


# ---------------------------------------------------------------------------
# 合成测试数据
# ---------------------------------------------------------------------------

# SPDX JSON 格式标准样例
SAMPLE_SPEX_JSON = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "example-hospital-his-sbom",
    "documentNamespace": "https://example.com/his-sbom",
    "creationInfo": {
        "created": "2024-01-15T10:00:00Z",
        "creators": ["Tool: spdx-sbom-generator"],
    },
    "packages": [
        {
            "SPDXID": "SPDXRef-Package-log4j",
            "name": "log4j-core",
            "versionInfo": "2.0.0-beta",
            "downloadLocation": "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.0.0-beta/log4j-core-2.0.0-beta.jar",
            "licenseDeclared": "Apache-2.0",
            "licenseConcluded": "Apache-2.0",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:maven/org.apache.logging.log4j/log4j-core@2.0.0-beta",
                }
            ],
            "comment": "Apache Log4j 核心库",
        },
        {
            "SPDXID": "SPDXRef-Package-spring",
            "name": "spring-beans",
            "versionInfo": "5.3.30",
            "downloadLocation": "https://repo.spring.io/maven/org/springframework/spring-beans/5.3.30/spring-beans-5.3.30.jar",
            "licenseDeclared": "Apache-2.0",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:maven/org.springframework/spring-beans@5.3.30",
                }
            ],
        },
        {
            "SPDXID": "SPDXRef-Package-example",
            "name": "example-component-a",
            "versionInfo": "1.0.0",
            "downloadLocation": "NOASSERTION",
            "licenseDeclared": "MIT",
            "externalRefs": [],
        },
    ],
}

# SPDX Tag:Value 格式标准样例
SAMPLE_SPEX_TAGVALUE = """SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: example-hospital-emr-sbom
DocumentNamespace: https://example.com/emr-sbom

PackageName: log4j-core
SPDXID: SPDXRef-Package-log4j
PackageVersion: 2.0.0-beta
PackageDownloadLocation: https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.0.0-beta/log4j-core-2.0.0-beta.jar
FilesAnalyzed: false
PackageVerificationCode: 0 (d42a6ba0c1a1f6b6c6c3b6b6c6c3b6b6c6c3b6b6)
PackageLicenseDeclared: Apache-2.0
PackageLicenseConcluded: Apache-2.0
PackageComment: Apache Log4j 核心库
ExternalRef: PACKAGE-MANAGER purl pkg:maven/org.apache.logging.log4j/log4j-core@2.0.0-beta
ExternalRefComment: Reference that corresponds to package-url specification

PackageName: spring-beans
SPDXID: SPDXRef-Package-spring
PackageVersion: 5.3.30
PackageDownloadLocation: https://repo.spring.io/maven/org/springframework/spring-beans/5.3.30/spring-beans-5.3.30.jar
FilesAnalyzed: false
PackageLicenseDeclared: Apache-2.0

PackageName: example-component-a
SPDXID: SPDXRef-Package-example
PackageVersion: 1.0.0
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
PackageLicenseDeclared: MIT
"""

# 非法 JSON
INVALID_JSON = '{"spdxVersion": "SPDX-2.3", }'

# 缺失必填字段的 JSON
MISSING_REQUIRED_JSON = {
    "spdxVersion": "SPDX-2.3",
    # dataLicense 缺失
    # SPDXID 缺失
}

# 空 packages
EMPTY_PACKAGES_JSON = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "packages": [],
}


# ---------------------------------------------------------------------------
# 测试：JSON 正常解析
# ---------------------------------------------------------------------------

def test_parse_spdx_json_valid():
    result = parse_spdx_json(json.dumps(SAMPLE_SPEX_JSON))

    assert isinstance(result, ParseResult)
    assert result.format == "spdx"
    assert result.validation_report.valid is True
    assert result.validation_report.version == "SPDX-2.3"

    doc = result.document
    assert len(doc.components) == 3

    comp_names = {c.name for c in doc.components}
    assert "log4j-core" in comp_names
    assert "spring-beans" in comp_names
    assert "example-component-a" in comp_names

    # 检查 log4j-core 详细信息
    log4j = next(c for c in doc.components if c.name == "log4j-core")
    assert log4j.version == "2.0.0-beta"
    assert log4j.license == "Apache-2.0"
    assert log4j.purl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.0.0-beta"
    assert log4j.description == "Apache Log4j 核心库"

    # 检查 metadata
    assert result.document.metadata.get("spdxVersion") == "SPDX-2.3"


def test_parse_spdx_json_as_dict():
    """直接传入 dict 而非 JSON 字符串"""
    result = parse_spdx_json(SAMPLE_SPEX_JSON)
    assert result.validation_report.valid is True
    assert len(result.document.components) == 3


def test_parse_spdx_json_with_source_file():
    result = parse_spdx_json(json.dumps(SAMPLE_SPEX_JSON), source_file="bom.spdx.json")
    assert result.source_file == "bom.spdx.json"


# ---------------------------------------------------------------------------
# 测试：Tag:Value 正常解析
# ---------------------------------------------------------------------------

def test_parse_spdx_tagvalue_valid():
    result = parse_spdx_tagvalue(SAMPLE_SPEX_TAGVALUE)

    assert isinstance(result, ParseResult)
    assert result.format == "spdx"
    assert result.validation_report.valid is True
    assert result.validation_report.version == "SPDX-2.3"

    doc = result.document
    assert len(doc.components) == 3

    comp_names = {c.name for c in doc.components}
    assert "log4j-core" in comp_names
    assert "spring-beans" in comp_names
    assert "example-component-a" in comp_names

    # 检查 log4j-core 详细信息
    log4j = next(c for c in doc.components if c.name == "log4j-core")
    assert log4j.version == "2.0.0-beta"
    assert log4j.license == "Apache-2.0"
    assert log4j.purl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.0.0-beta"
    assert log4j.description == "Apache Log4j 核心库"


def test_parse_spdx_tagvalue_with_source_file():
    result = parse_spdx_tagvalue(SAMPLE_SPEX_TAGVALUE, source_file="bom.spdx")
    assert result.source_file == "bom.spdx"


# ---------------------------------------------------------------------------
# 测试：非法格式处理
# ---------------------------------------------------------------------------

def test_parse_spdx_invalid_json_raises():
    with pytest.raises(json.JSONDecodeError):
        parse_spdx_json(INVALID_JSON)


def test_parse_spdx_missing_required_fields():
    """缺失 dataLicense 和 SPDXID 时，valid=False 但不抛异常"""
    result = parse_spdx_json(json.dumps(MISSING_REQUIRED_JSON))
    assert result.validation_report.valid is False
    assert "dataLicense" in result.validation_report.missing_fields
    assert "spdxId" in result.validation_report.missing_fields


# ---------------------------------------------------------------------------
# 测试：去重
# ---------------------------------------------------------------------------

def test_parse_spdx_deduplicates_components():
    data_with_dup = SAMPLE_SPEX_JSON.copy()
    dup_package = SAMPLE_SPEX_JSON["packages"][0].copy()
    dup_package["SPDXID"] = "SPDXRef-Package-log4j-dup"
    data_with_dup["packages"] = SAMPLE_SPEX_JSON["packages"] + [dup_package]

    result = parse_spdx_json(json.dumps(data_with_dup))
    # log4j-core 重复，去重后应只剩 3 个
    assert len(result.document.components) == 3


# ---------------------------------------------------------------------------
# 测试：空 packages
# ---------------------------------------------------------------------------

def test_parse_spdx_empty_packages():
    result = parse_spdx_json(json.dumps(EMPTY_PACKAGES_JSON))
    assert result.validation_report.valid is True
    assert len(result.document.components) == 0
    assert len(result.validation_report.warnings) > 0


# ---------------------------------------------------------------------------
# 测试：ParseResult.to_dict()
# ---------------------------------------------------------------------------

def test_parse_result_to_dict():
    result = parse_spdx_json(json.dumps(SAMPLE_SPEX_JSON))
    d = result.to_dict()

    assert d["format"] == "spdx"
    assert d["validation_report"]["valid"] is True
    assert d["validation_report"]["version"] == "SPDX-2.3"
    assert "document" in d
    assert len(d["document"]["components"]) == 3


# ---------------------------------------------------------------------------
# 测试：license 字段提取
# ---------------------------------------------------------------------------

def test_parse_spdx_license_declared_only():
    """只有 licenseDeclared，没有 licenseConcluded"""
    data = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "packages": [
            {
                "name": "comp-license-test",
                "licenseDeclared": "GPL-3.0-only",
            }
        ],
    }
    result = parse_spdx_json(json.dumps(data))
    comp = result.document.components[0]
    assert comp.license == "GPL-3.0-only"


def test_parse_spdx_license_concluded_fallback():
    """没有 licenseDeclared，用 licenseConcluded"""
    data = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "packages": [
            {
                "name": "comp-concluded-test",
                "licenseConcluded": "BSD-3-Clause",
            }
        ],
    }
    result = parse_spdx_json(json.dumps(data))
    comp = result.document.components[0]
    assert comp.license == "BSD-3-Clause"


# ---------------------------------------------------------------------------
# 测试：version 字段提取（不同字段名）
# ---------------------------------------------------------------------------

def test_parse_spdx_version_info():
    """versionInfo字段"""
    data = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "packages": [
            {
                "name": "comp-version-test",
                "versionInfo": "3.5.1",
            }
        ],
    }
    result = parse_spdx_json(json.dumps(data))
    comp = result.document.components[0]
    assert comp.version == "3.5.1"


# ---------------------------------------------------------------------------
# 测试：purl 从 externalRefs提取
# ---------------------------------------------------------------------------

def test_parse_spdx_purl_from_external_refs():
    """purl 从 externalRefs 的 referenceLocator 提取"""
    data = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "packages": [
            {
                "name": "comp-purl-test",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:npm/example@1.0.0",
                    }
                ],
            }
        ],
    }
    result = parse_spdx_json(json.dumps(data))
    comp = result.document.components[0]
    assert comp.purl == "pkg:npm/example@1.0.0"


# ---------------------------------------------------------------------------
# 测试：tagvalue 行解析边界
# ---------------------------------------------------------------------------

def test_parse_spdx_tagvalue_empty():
    """空内容"""
    result = parse_spdx_tagvalue("")
    assert result.validation_report.valid is False


def test_parse_spdx_tagvalue_no_packages():
    """只有头部，没有 Package"""
    tagvalue_no_pkg = """SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: empty-sbom
"""
    result = parse_spdx_tagvalue(tagvalue_no_pkg)
    # 缺少 dataLicense 应该是 valid=False
    # 但我们提取 packages 为空，warning 会有
    assert len(result.document.components) == 0


def test_parse_spdx_tagvalue_single_package():
    """只有一个 Package"""
    single_pkg = """SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT

PackageName: single-component
PackageVersion: 1.0.0
PackageLicenseDeclared: MIT
"""
    result = parse_spdx_tagvalue(single_pkg)
    assert len(result.document.components) == 1
    comp = result.document.components[0]
    assert comp.name == "single-component"
    assert comp.version == "1.0.0"
    assert comp.license == "MIT"


# ---------------------------------------------------------------------------
# 测试：SPDXValidationReport.to_dict()
# ---------------------------------------------------------------------------

def test_spdx_validation_report_to_dict():
    report = SPDXValidationReport(
        valid=False,
        version="SPDX-2.3",
        missing_fields=["dataLicense", "spdxId"],
        warnings=["no packages found"],
    )
    d = report.to_dict()

    assert d["valid"] is False
    assert d["version"] == "SPDX-2.3"
    assert d["format"] == "spdx"
    assert "dataLicense" in d["missing_fields"]
    assert "spdxId" in d["missing_fields"]
    assert "no packages found" in d["warnings"]