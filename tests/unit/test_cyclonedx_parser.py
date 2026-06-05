"""
单元测试：CycloneDX 解析器

覆盖正常解析、非法 JSON、非法 XML、缺失必填字段等边界情况。
"""

import json
import sys
import os
from pathlib import Path

# 确保 src 模块可导入
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

import pytest

from src.modules.m2_parser.cyclonedx_parser import (
    CycloneDXValidationReport,
    ParseResult,
    parse_cyclonedx_json,
    parse_cyclonedx_xml,
)


# ---------------------------------------------------------------------------
# 合成测试数据
# ---------------------------------------------------------------------------

SAMPLE_CYCLONEDX_JSON = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:6a6b6e6e-7777-8888-9999-000000000001",
    "version": 1,
    "metadata": {
        "timestamp": "2024-01-15T10:30:00Z",
        "component": {
            "name": "example-hospital-his",
            "version": "3.2.1",
            "supplier": {"name": "某医疗科技公司"},
        },
        "tools": [
            {"name": "cyclonedx-cli", "version": "0.25.0"},
        ],
    },
    "components": [
        {
            "type": "library",
            "name": "log4j-core",
            "version": "2.0.0-beta",
            "group": "org.apache.logging.log4j",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.0.0-beta",
            "description": "Apache Log4j 核心库",
            "hashes": [
                {"alg": "SHA-256", "content": "a1b2c3d4e5f6"},
                {"alg": "MD5", "content": "f6e5d4c3b2a1"},
            ],
            "license-choices": [
                {
                    "license-choice": {
                        "license": {"id": "Apache-2.0"},
                    }
                }
            ],
        },
        {
            "type": "library",
            "name": "spring-beans",
            "version": "5.3.30",
            "group": "org.springframework",
            "purl": "pkg:maven/org.springframework/spring-beans@5.3.30",
            "description": "Spring Framework Beans",
            "hashes": [
                {"alg": "SHA-256", "content": "b2c3d4e5f6a1"},
            ],
            "license-choices": [
                {
                    "license-choice": {
                        "license": {"name": "Apache License 2.0"},
                    }
                }
            ],
        },
        {
            "type": "library",
            "name": "example-component-a",
            "version": "1.0.0",
            "purl": "pkg:npm/example-component-a@1.0.0",
            "description": "示例组件（无版本范围漏洞测试）",
            "hashes": [],
            "license-choices": [],
        },
    ],
}

SAMPLE_CYCLONEDX_XML = """<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5"
     serialNumber="urn:uuid:6a6b6e6e-7777-8888-9999-000000000002"
     specVersion="1.5"
     version="1">
  <metadata>
    <timestamp>2024-01-15T11:00:00Z</timestamp>
    <component type="application">
      <name>example-hospital-emr</name>
      <version>2.1.0</version>
      <supplier>某医疗信息公司</supplier>
    </component>
  </metadata>
  <components>
    <component type="library">
      <name>example-lib-x</name>
      <version>1.2.3</version>
      <group>com.example</group>
      <description>示例库</description>
      <hashes>
        <hash alg="SHA-256">c3d4e5f6a1b2</hash>
      </hashes>
      <license-choices>
        <license-choice>
          <license>
            <id>MIT</id>
          </license>
        </license-choice>
      </license-choices>
      <externalReferences>
        <reference type="purl">
          <url>pkg:maven/com.example/example-lib-x@1.2.3</url>
        </reference>
      </externalReferences>
    </component>
    <component type="library">
      <name>example-lib-y</name>
      <version>0.9.1</version>
      <description>无 purl 的示例库</description>
      <license-choices>
        <license-choice>
          <license>
            <name>Unknown</name>
          </license>
        </license-choice>
      </license-choices>
    </component>
  </components>
</bom>
"""

INVALID_JSON = '{"bomFormat": "CycloneDX", "specVersion": }'  # 非法 JSON

MISSING_REQUIRED_JSON = {
    "bomFormat": "CycloneDX",
    # specVersion 缺失
}


# ---------------------------------------------------------------------------
# 测试：JSON 正常解析
# ---------------------------------------------------------------------------

def test_parse_cyclonedx_json_valid():
    result = parse_cyclonedx_json(json.dumps(SAMPLE_CYCLONEDX_JSON))

    assert isinstance(result, ParseResult)
    assert result.format == "cyclonedx"
    assert result.validation_report.valid is True
    assert result.validation_report.version == "1.5"

    doc = result.document
    assert len(doc.components) == 3

    # 检查组件解析正确
    comp_names = {c.name for c in doc.components}
    assert "log4j-core" in comp_names
    assert "spring-beans" in comp_names
    assert "example-component-a" in comp_names

    # 检查 version
    log4j = next(c for c in doc.components if c.name == "log4j-core")
    assert log4j.version == "2.0.0-beta"
    assert log4j.group == "org.apache.logging.log4j"
    assert log4j.purl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.0.0-beta"
    assert log4j.license == "Apache-2.0"
    assert "SHA-256" in {h.alg for h in log4j.hashes}
    assert "MD5" in {h.alg for h in log4j.hashes}

    # 检查 metadata
    assert result.document.metadata.get("timestamp") == "2024-01-15T10:30:00Z"
    assert result.document.metadata.get("app", {}).get("name") == "example-hospital-his"


def test_parse_cyclonedx_json_as_dict():
    """直接传入 dict 而非 JSON 字符串"""
    result = parse_cyclonedx_json(SAMPLE_CYCLONEDX_JSON)
    assert result.validation_report.valid is True
    assert len(result.document.components) == 3


def test_parse_cyclonedx_json_with_source_file():
    result = parse_cyclonedx_json(json.dumps(SAMPLE_CYCLONEDX_JSON), source_file="bom.json")
    assert result.source_file == "bom.json"


# ---------------------------------------------------------------------------
# 测试：XML 正常解析
# ---------------------------------------------------------------------------

def test_parse_cyclonedx_xml_valid():
    result = parse_cyclonedx_xml(SAMPLE_CYCLONEDX_XML)

    assert isinstance(result, ParseResult)
    assert result.format == "cyclonedx"
    assert result.validation_report.valid is True
    assert result.validation_report.version == "1.5"

    doc = result.document
    assert len(doc.components) == 2

    comp_names = {c.name for c in doc.components}
    assert "example-lib-x" in comp_names
    assert "example-lib-y" in comp_names

    # example-lib-x 详细检查
    lib_x = next(c for c in doc.components if c.name == "example-lib-x")
    assert lib_x.version == "1.2.3"
    assert lib_x.group == "com.example"
    assert lib_x.purl == "pkg:maven/com.example/example-lib-x@1.2.3"
    assert lib_x.license == "MIT"
    hash_algs = {h.alg for h in lib_x.hashes}
    assert "SHA-256" in hash_algs
    sha256_entry = next(h for h in lib_x.hashes if h.alg == "SHA-256")
    assert sha256_entry.content == "c3d4e5f6a1b2"

    # example-lib-y 无 purl
    lib_y = next(c for c in doc.components if c.name == "example-lib-y")
    assert lib_y.purl is None
    assert lib_y.license == "Unknown"

    # metadata
    assert result.document.metadata.get("timestamp") == "2024-01-15T11:00:00Z"


def test_parse_cyclonedx_xml_with_source_file():
    result = parse_cyclonedx_xml(SAMPLE_CYCLONEDX_XML, source_file="bom.xml")
    assert result.source_file == "bom.xml"


# ---------------------------------------------------------------------------
# 测试：非法格式处理
# ---------------------------------------------------------------------------

def test_parse_cyclonedx_invalid_json_raises():
    with pytest.raises(json.JSONDecodeError):
        parse_cyclonedx_json(INVALID_JSON)


def test_parse_cyclonedx_missing_required_fields():
    """缺失 specVersion 时，valid=False 但不抛异常"""
    result = parse_cyclonedx_json(json.dumps(MISSING_REQUIRED_JSON))
    assert result.validation_report.valid is False
    assert "specVersion" in result.validation_report.missing_fields


# ---------------------------------------------------------------------------
# 测试：去重
# ---------------------------------------------------------------------------

def test_parse_cyclonedx_deduplicates_components():
    data_with_dup = SAMPLE_CYCLONEDX_JSON.copy()
    dup_component = SAMPLE_CYCLONEDX_JSON["components"][0].copy()
    data_with_dup["components"] = SAMPLE_CYCLONEDX_JSON["components"] + [dup_component]

    result = parse_cyclonedx_json(json.dumps(data_with_dup))
    # 去重后应只剩 3 个（原本 3 个 + 1 个重复 = 3 个）
    assert len(result.document.components) == 3


# ---------------------------------------------------------------------------
# 测试：空 components
# ---------------------------------------------------------------------------

def test_parse_cyclonedx_empty_components():
    empty_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [],
    }
    result = parse_cyclonedx_json(json.dumps(empty_data))
    assert result.validation_report.valid is True
    assert len(result.document.components) == 0


# ---------------------------------------------------------------------------
# 测试：ParseResult.to_dict()
# ---------------------------------------------------------------------------

def test_parse_result_to_dict():
    result = parse_cyclonedx_json(json.dumps(SAMPLE_CYCLONEDX_JSON))
    d = result.to_dict()

    assert d["format"] == "cyclonedx"
    assert d["validation_report"]["valid"] is True
    assert d["validation_report"]["version"] == "1.5"
    assert "document" in d
    assert len(d["document"]["components"]) == 3


# ---------------------------------------------------------------------------
# 测试：license 多种格式
# ---------------------------------------------------------------------------

def test_parse_cyclonedx_license_by_id():
    """license 用 id 字段"""
    data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "name": "comp-a",
                "license-choices": [
                    {"license-choice": {"license": {"id": "Apache-2.0"}}}
                ],
            }
        ],
    }
    result = parse_cyclonedx_json(json.dumps(data))
    comp = result.document.components[0]
    assert comp.license == "Apache-2.0"


def test_parse_cyclonedx_license_by_name():
    """license 用 name 字段"""
    data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "name": "comp-b",
                "license-choices": [
                    {"license-choice": {"license": {"name": "MIT License"}}}
                ],
            }
        ],
    }
    result = parse_cyclonedx_json(json.dumps(data))
    comp = result.document.components[0]
    assert comp.license == "MIT License"


# ---------------------------------------------------------------------------
# 测试：hash 格式兼容（dict vs list）
# ---------------------------------------------------------------------------

def test_parse_cyclonedx_hash_dict_format():
    """hashes 为 dict 格式（alg -> content）"""
    data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "name": "comp-hash-dict",
                "hashes": {"SHA-512": "abc123def456"},
            },
        ],
    }
    result = parse_cyclonedx_json(json.dumps(data))
    comp = result.document.components[0]
    # hashes 存储为 list[HashEntrySchema]，验证 list 内有对应条目
    hash_algs = {h.alg for h in comp.hashes}
    assert "SHA-512" in hash_algs
    sha512_entry = next(h for h in comp.hashes if h.alg == "SHA-512")
    assert sha512_entry.content == "abc123def456"


def test_parse_cyclonedx_hash_list_format():
    """hashes 为 list 格式（CycloneDX 标准）"""
    data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "name": "comp-hash-list",
                "hashes": [
                    {"alg": "SHA-256", "content": "fedcba654321"},
                ],
            },
        ],
    }
    result = parse_cyclonedx_json(json.dumps(data))
    comp = result.document.components[0]
    assert len(comp.hashes) == 1
    assert comp.hashes[0].alg == "SHA-256"
    assert comp.hashes[0].content == "fedcba654321"