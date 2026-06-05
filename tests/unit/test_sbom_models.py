"""Task 4 测试：SBOM 统一数据模型"""

import json
import os
import sys
from pathlib import Path

import pytest

# 确保项目根目录在 sys.path 中（避免与 site-packages 的 src 冲突）
# tests/unit/test_xxx.py → parent.parent.parent = 项目根
_project_root = Path(__file__).parent.parent.parent
if str(_project_root) not in sys.path:
    sys.path.insert(0, str(_project_root))

# 直接加载本地模块（绕过命名冲突）
import importlib.util

_sbom_spec = importlib.util.spec_from_file_location(
    "models.sbom",
    _project_root / "src" / "models" / "sbom.py"
)
sbom_module = importlib.util.module_from_spec(_sbom_spec)
# 注册到 sys.modules 以便 dataclass 装饰器能正确定位模块
sys.modules["models.sbom"] = sbom_module
_sbom_spec.loader.exec_module(sbom_module)

# 导出测试所需的符号
Component = sbom_module.Component
SBOMDocument = sbom_module.SBOMDocument
ComponentSchema = sbom_module.ComponentSchema
SBOMDocumentSchema = sbom_module.SBOMDocumentSchema
build_purl = sbom_module.build_purl
parse_purl = sbom_module.parse_purl
normalize_purl = sbom_module.normalize_purl
sbom_to_json = sbom_module.sbom_to_json
sbom_from_json = sbom_module.sbom_from_json


# ----------------------------------------------------------------------
# 合成 CycloneDX JSON（用于测试）
# ----------------------------------------------------------------------

SYNTHETIC_CYCLONEDX = {
    "metadata": {
        "timestamp": "2026-06-05T10:00:00Z",
        "tools": [{"name": "cyclonedx-python-lib", "version": "3.0.0"}],
        "authors": [{"name": "测试厂商", "email": "vendor@example.com"}],
    },
    "components": [
        {
            "name": "example-component-a",
            "version": "1.0.0",
            "license": "Apache-2.0",
            "purl": "pkg:pypi/example-component-a@1.0.0",
            "hashes": [{"alg": "SHA-256", "content": "abc123def456"}],
            "description": "测试组件 A",
        },
        {
            "name": "example-component-b",
            "version": "2.3.4-beta",
            "license": "MIT",
            "purl": "pkg:npm/example-component-b@2.3.4-beta",
            "hashes": [{"alg": "SHA-512", "content": "fedcba9876543210"}],
        },
        {
            "name": "example-component-c",
            "version": "0.9.0",
            "license": "Unknown",
            "purl": None,
            "hashes": [],
        },
    ],
    "external_ids": {"bom-id": "urn:uuid:test-1234"},
    "format": "cyclonedx",
    "source_file": "sample_cyclonedx.json",
}


# ----------------------------------------------------------------------
# Component 领域模型测试
# ----------------------------------------------------------------------

def test_component_from_dict():
    data = {
        "name": "log4j-core",
        "version": "2.14.1",
        "license": "Apache-2.0",
        "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
        "hashes": {"SHA-256": "deadbeef"},
        "description": "Log4j 核心库",
        "group": "org.apache.logging",
    }
    comp = Component.from_dict(data)
    assert comp.name == "log4j-core"
    assert comp.version == "2.14.1"
    assert comp.license == "Apache-2.0"
    assert comp.purl == "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    assert comp.hashes == {"SHA-256": "deadbeef"}
    assert comp.description == "Log4j 核心库"
    assert comp.group == "org.apache.logging"


def test_component_to_dict_roundtrip():
    comp = Component(
        name="requests",
        version="2.28.0",
        license="Apache-2.0",
        purl="pkg:pypi/requests@2.28.0",
        hashes={"SHA-256": "abc123"},
        description="HTTP 库",
        group=None,
    )
    roundtrip = Component.from_dict(comp.to_dict())
    assert roundtrip.name == comp.name
    assert roundtrip.version == comp.version
    assert roundtrip.license == comp.license
    assert roundtrip.purl == comp.purl
    assert roundtrip.hashes == comp.hashes


def test_component_hash_equality():
    c1 = Component(name="foo", version="1.0.0")
    c2 = Component(name="foo", version="1.0.0")
    c3 = Component(name="foo", version="2.0.0")
    assert hash(c1) == hash(c2)
    assert hash(c1) != hash(c3)


# ----------------------------------------------------------------------
# SBOMDocument 领域模型测试
# ----------------------------------------------------------------------

def test_sbom_document_from_dict():
    doc = SBOMDocument.from_dict(SYNTHETIC_CYCLONEDX)
    assert len(doc.components) == 3
    assert doc.format == "cyclonedx"
    assert doc.metadata["timestamp"] == "2026-06-05T10:00:00Z"
    assert doc.external_ids["bom-id"] == "urn:uuid:test-1234"


def test_sbom_document_deduplicate():
    doc = SBOMDocument.from_dict(SYNTHETIC_CYCLONEDX)
    # 添加重复组件
    dup = Component(name="example-component-a", version="1.0.0")
    doc.components.append(dup)
    assert len(doc.components) == 4
    doc.deduplicate_components()
    assert len(doc.components) == 3


def test_sbom_document_to_dict_roundtrip():
    doc = SBOMDocument.from_dict(SYNTHETIC_CYCLONEDX)
    roundtrip = SBOMDocument.from_dict(doc.to_dict())
    assert len(roundtrip.components) == len(doc.components)
    assert roundtrip.format == doc.format


# ----------------------------------------------------------------------
# Pydantic Schema 测试
# ----------------------------------------------------------------------

def test_component_schema_from_dict():
    data = {
        "name": "example-component-a",
        "version": "1.0.0",
        "license": "Apache-2.0",
        "purl": "pkg:pypi/example-component-a@1.0.0",
        "hashes": [{"alg": "SHA-256", "content": "abc123def456"}],
    }
    schema = ComponentSchema(**data)
    assert schema.name == "example-component-a"
    assert schema.version == "1.0.0"
    assert len(schema.hashes) == 1
    assert schema.hashes[0].alg == "SHA-256"


def test_component_schema_from_domain():
    comp = Component(
        name="requests",
        version="2.28.0",
        license="Apache-2.0",
        purl="pkg:pypi/requests@2.28.0",
        hashes={"SHA-256": "deadbeef"},
    )
    schema = ComponentSchema.from_domain(comp)
    assert schema.name == "requests"
    assert schema.version == "2.28.0"
    assert schema.to_domain() == comp


def test_sbom_document_schema_from_dict():
    schema = SBOMDocumentSchema.from_dict(SYNTHETIC_CYCLONEDX)
    assert len(schema.components) == 3
    assert schema.format == "cyclonedx"
    assert schema.metadata["timestamp"] == "2026-06-05T10:00:00Z"


def test_sbom_document_schema_deduplicate():
    schema = SBOMDocumentSchema.from_dict(SYNTHETIC_CYCLONEDX)
    dup_comp = ComponentSchema(
        name="example-component-a",
        version="1.0.0",
        license="Apache-2.0",
        purl="pkg:pypi/example-component-a@1.0.0",
        hashes=[],
    )
    schema.components.append(dup_comp)
    assert len(schema.components) == 4
    schema.deduplicate()
    assert len(schema.components) == 3


def test_sbom_schema_from_domain():
    domain = SBOMDocument.from_dict(SYNTHETIC_CYCLONEDX)
    schema = SBOMDocumentSchema.from_domain(domain)
    assert len(schema.components) == 3
    assert schema.to_domain() == domain


# ----------------------------------------------------------------------
# PURL 辅助函数测试
# ----------------------------------------------------------------------

def test_build_purl_basic():
    purl = build_purl("pypi", "requests", "2.28.0")
    assert purl == "pkg:pypi/requests@2.28.0"


def test_build_purl_with_namespace():
    purl = build_purl("npm", "lodash", "4.17.21", namespace="lodash")
    assert purl == "pkg:npm/lodash/lodash@4.17.21"


def test_build_purl_no_version():
    purl = build_purl("maven", "com.example/my-library")
    assert purl == "pkg:maven/com.example/my-library"
    assert "@" not in purl


def test_build_purl_qualifiers():
    purl = build_purl("pypi", "requests", "2.28.0", qualifiers={"foo": "bar"})
    assert "pkg:pypi/requests@2.28.0?foo=bar" == purl


def test_parse_purl_full():
    parts = parse_purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar")
    assert parts["type"] == "maven"
    assert parts["namespace"] == "org.apache.logging.log4j"
    assert parts["name"] == "log4j-core"
    assert parts["version"] == "2.14.1"
    assert parts["qualifiers"]["type"] == "jar"


def test_parse_purl_no_namespace():
    parts = parse_purl("pkg:pypi/requests@2.28.0")
    assert parts["type"] == "pypi"
    assert parts["namespace"] is None
    assert parts["name"] == "requests"
    assert parts["version"] == "2.28.0"


def test_parse_purl_no_version():
    parts = parse_purl("pkg:npm/lodash")
    assert parts["type"] == "npm"
    assert parts["name"] == "lodash"
    assert parts["version"] is None


def test_parse_purl_invalid():
    import pytest
    with pytest.raises(ValueError):
        parse_purl("not-a-purl")
    with pytest.raises(ValueError):
        parse_purl("pkg:")
    with pytest.raises(ValueError):
        parse_purl("")


def test_normalize_purl():
    purl = normalize_purl("PKG:Pypi/Requests@2.28.0")
    assert purl == "pkg:pypi/requests@2.28.0"


def test_normalize_purl_invalid():
    result = normalize_purl("not-a-purl")
    assert result == "not-a-purl"


# ----------------------------------------------------------------------
# JSON 序列化测试
# ----------------------------------------------------------------------

def test_sbom_to_json():
    doc = SBOMDocument.from_dict(SYNTHETIC_CYCLONEDX)
    s = sbom_to_json(doc, ensure_ascii=False)
    parsed = json.loads(s)
    assert parsed["format"] == "cyclonedx"
    assert len(parsed["components"]) == 3


def test_sbom_from_json():
    doc = SBOMDocument.from_dict(SYNTHETIC_CYCLONEDX)
    s = json.dumps(doc.to_dict())
    roundtrip = sbom_from_json(s)
    assert roundtrip.format == doc.format
    assert len(roundtrip.components) == len(doc.components)


# ----------------------------------------------------------------------
# 组件去重边界情况
# ----------------------------------------------------------------------

def test_deduplicate_empty_version():
    """version=None 的组件应能正常去重"""
    doc = SBOMDocument(components=[])
    doc.components.append(Component(name="foo", version=None))
    doc.components.append(Component(name="foo", version=None))
    doc.deduplicate_components()
    assert len(doc.components) == 1


def test_deduplicate_mixed_version():
    """version 存在与否不影响 name 相同的组件被识别为不同 key"""
    doc = SBOMDocument(components=[])
    doc.components.append(Component(name="foo", version="1.0.0"))
    doc.components.append(Component(name="foo", version=None))
    doc.components.append(Component(name="foo", version="1.0.0"))
    doc.deduplicate_components()
    assert len(doc.components) == 2


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v"])