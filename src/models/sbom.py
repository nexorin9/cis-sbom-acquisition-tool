"""SBOM 统一数据模型（CycloneDX / SPDX 共用）"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Optional

try:
    from pydantic import BaseModel, Field, field_validator
except ImportError:  # pragma: no cover
    # fallback for environments without pydantic
    class BaseModel:
        pass

    class Field:
        def __init__(self, *args, **kwargs):
            pass

    def field_validator(*args, **kwargs):
        def decorator(func):
            return func
        return decorator


# ----------------------------------------------------------------------
# Domain models (plain Python, no external deps)
# ----------------------------------------------------------------------


@dataclass
class Component:
    """语言无关的 SBOM 组件模型（CycloneDX / SPDX 共用）"""
    name: str
    version: Optional[str] = None
    license: Optional[str] = None
    purl: Optional[str] = None
    hashes: dict[str, str] = field(default_factory=dict)  # alg -> value, e.g. {"SHA-256": "..."}
    description: Optional[str] = None
    group: Optional[str] = None  # namespace / group in purl

    def __hash__(self):
        return hash((self.name, self.version or ""))

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "license": self.license,
            "purl": self.purl,
            "hashes": self.hashes,
            "description": self.description,
            "group": self.group,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Component":
        hashes_raw = data.get("hashes", {})
        # 兼容 CycloneDX list 格式 [{"alg": "SHA-256", "content": "..."}]
        if isinstance(hashes_raw, list):
            hashes = {item["alg"].upper(): item["content"] for item in hashes_raw if "alg" in item}
        else:
            hashes = hashes_raw
        return cls(
            name=data.get("name", ""),
            version=data.get("version"),
            license=data.get("license"),
            purl=data.get("purl"),
            hashes=hashes,
            description=data.get("description"),
            group=data.get("group"),
        )


@dataclass
class SBOMDocument:
    """语言无关的 SBOM 文档模型"""
    metadata: dict[str, Any] = field(default_factory=dict)
    components: list[Component] = field(default_factory=list)
    licenses: list[str] = field(default_factory=list)
    external_ids: dict[str, str] = field(default_factory=dict)
    format: Optional[str] = None  # "cyclonedx" / "spdx" / "excel"
    source_file: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "metadata": self.metadata,
            "components": [c.to_dict() for c in self.components],
            "licenses": self.licenses,
            "external_ids": self.external_ids,
            "format": self.format,
            "source_file": self.source_file,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SBOMDocument":
        components = [Component.from_dict(c) for c in data.get("components", [])]
        return cls(
            metadata=data.get("metadata", {}),
            components=components,
            licenses=data.get("licenses", []),
            external_ids=data.get("external_ids", {}),
            format=data.get("format"),
            source_file=data.get("source_file"),
        )

    def deduplicate_components(self) -> "SBOMDocument":
        """相同 name+version 只保留一条（保留第一个）"""
        seen: dict[tuple[str, Optional[str]], Component] = {}
        for comp in self.components:
            key = (comp.name, comp.version)
            if key not in seen:
                seen[key] = comp
        self.components = list(seen.values())
        return self


# ----------------------------------------------------------------------
# Pydantic schemas (API / serialization layer)
# ----------------------------------------------------------------------


class HashEntrySchema(BaseModel):
    alg: str = Field(description="哈希算法，如 SHA-256、SHA-512")
    content: str = Field(description="哈希值（小写十六进制）")

    @field_validator("alg")
    @classmethod
    def normalize_alg(cls, v: str) -> str:
        return v.upper()


class ComponentSchema(BaseModel):
    name: str = Field(..., description="组件名称")
    version: Optional[str] = Field(None, description="语义化版本，如 2.14.1")
    license: Optional[str] = Field(None, description="SPDX License ID 或 'Unknown'")
    purl: Optional[str] = Field(None, description="Package URL，格式：pkg:type/name@version")
    hashes: list[HashEntrySchema] = Field(default_factory=[], description="加密哈希列表")
    description: Optional[str] = Field(None, description="组件描述")
    group: Optional[str] = Field(None, description="组件分组/命名空间")

    def to_domain(self) -> Component:
        return Component(
            name=self.name,
            version=self.version,
            license=self.license,
            purl=self.purl,
            hashes={h.alg: h.content for h in self.hashes},
            description=self.description,
            group=self.group,
        )

    @classmethod
    def from_domain(cls, comp: Component) -> "ComponentSchema":
        return cls(
            name=comp.name,
            version=comp.version,
            license=comp.license,
            purl=comp.purl,
            hashes=[HashEntrySchema(alg=k, content=v) for k, v in comp.hashes.items()],
            description=comp.description,
            group=comp.group,
        )


class SBOMDocumentSchema(BaseModel):
    metadata: dict[str, Any] = Field(default_factory=dict, description="SBOM 元数据（作者/时间戳/工具信息）")
    components: list[ComponentSchema] = Field(default_factory=[], description="组件列表")
    licenses: list[str] = Field(default_factory=[], description="整体许可证列表")
    external_ids: dict[str, str] = Field(default_factory=dict, description="外部标识符（SPDXID/CycloneDX BOM-UUID 等）")
    format: Optional[str] = Field(None, description="来源格式：cyclonedx / spdx / excel")
    source_file: Optional[str] = Field(None, description="来源文件名")

    def to_domain(self) -> SBOMDocument:
        return SBOMDocument(
            metadata=self.metadata,
            components=[c.to_domain() for c in self.components],
            licenses=self.licenses,
            external_ids=self.external_ids,
            format=self.format,
            source_file=self.source_file,
        )

    @classmethod
    def from_domain(cls, doc: SBOMDocument) -> "SBOMDocumentSchema":
        return cls(
            metadata=doc.metadata,
            components=[ComponentSchema.from_domain(c) for c in doc.components],
            licenses=doc.licenses,
            external_ids=doc.external_ids,
            format=doc.format,
            source_file=doc.source_file,
        )

    @classmethod
    def from_dict(cls, data: dict) -> "SBOMDocumentSchema":
        """从字典构造（兼容解析器输出）"""
        if isinstance(data, SBOMDocument):
            return cls.from_domain(data)
        components = [
            ComponentSchema(**c) if isinstance(c, dict) else c
            for c in data.get("components", [])
        ]
        return cls(
            metadata=data.get("metadata", {}),
            components=components,
            licenses=data.get("licenses", []),
            external_ids=data.get("external_ids", {}),
            format=data.get("format"),
            source_file=data.get("source_file"),
        )

    def deduplicate(self) -> "SBOMDocumentSchema":
        """相同 name+version 只保留一条（保留第一个）"""
        seen: dict[tuple[str, Optional[str]], ComponentSchema] = {}
        for comp in self.components:
            key = (comp.name, comp.version)
            if key not in seen:
                seen[key] = comp
        self.components = list(seen.values())
        return self


# ----------------------------------------------------------------------
# PURL 标准化辅助函数
# ----------------------------------------------------------------------


def build_purl(
    pkg_type: str,
    name: str,
    version: Optional[str] = None,
    namespace: Optional[str] = None,
    qualifiers: Optional[dict[str, str]] = None,
) -> str:
    """
    构建标准 Package URL。

    格式：pkg:<type>/[<namespace>/]<name>@<version>[?qualifiers]

    Examples:
        build_purl("pypi", "requests", "2.28.0")
        build_purl("npm", "lodash", "4.17.21", namespace="lodash")
    """
    if not name:
        raise ValueError("purl name cannot be empty")

    # type 和 name 小写规范化
    pkg_type = pkg_type.lower()
    name = name.lower()

    # namespace 处理
    if namespace:
        namespace = namespace.lower().strip("/")
        part = f"{namespace}/{name}"
    else:
        part = name

    # version 处理
    if version:
        version = version.strip()
        url = f"pkg:{pkg_type}/{part}@{version}"
    else:
        url = f"pkg:{pkg_type}/{part}"

    # qualifiers
    if qualifiers:
        qs = "&".join(f"{k}={v}" for k, v in qualifiers.items())
        url = f"{url}?{qs}"

    return url


def parse_purl(purl: str) -> dict:
    """
    解析 Package URL 为各组成部分。

    Returns:
        dict with keys: type, namespace, name, version, qualifiers

    Raises:
        ValueError: if purl format is invalid
    """
    if not purl or not purl.startswith("pkg:"):
        raise ValueError(f"Invalid PURL: {purl!r} (must start with 'pkg:')")

    remain = purl[4:]  # strip "pkg:"

    # split scheme vs qualifiers
    if "?" in remain:
        base, qs = remain.split("?", 1)
        qualifiers = dict(q.split("=", 1) for q in qs.split("&") if "=" in q)
    else:
        base = remain
        qualifiers = {}

    # split type prefix (pkg_type/name[@version])
    if "/" not in base:
        raise ValueError(f"Invalid PURL: {purl!r} (missing '/')")

    type_with_slashes, name_part = base.split("/", 1)
    pkg_type = type_with_slashes.lower()

    # namespace / name[@version]
    if "@" in name_part:
        name_version, version = name_part.rsplit("@", 1)
        version = version.strip()
    else:
        name_version = name_part
        version = None

    if "/" in name_version:
        namespace, name = name_version.split("/", 1)
        namespace = namespace.lower()
    else:
        namespace = None
        name = name_version.lower()

    return {
        "type": pkg_type,
        "namespace": namespace,
        "name": name,
        "version": version,
        "qualifiers": qualifiers or {},
    }


def normalize_purl(purl: str) -> str:
    """将 PURL 标准化为小写格式（用于去重比对）"""
    try:
        parts = parse_purl(purl)
        return build_purl(
            pkg_type=parts["type"],
            name=parts["name"],
            version=parts.get("version"),
            namespace=parts.get("namespace"),
            qualifiers=parts.get("qualifiers"),
        )
    except ValueError:
        # 如果解析失败，返回小写原值
        return purl.lower()


# ----------------------------------------------------------------------
# JSON 序列化 helpers（与格式解析器共用）
# ----------------------------------------------------------------------


def sbom_to_json(doc: SBOMDocument, **kwargs) -> str:
    """SBOMDocument → JSON 字符串（用于存储 / 调试）"""
    return json.dumps(doc.to_dict(), **kwargs)


def sbom_from_json(s: str) -> SBOMDocument:
    """JSON 字符串 → SBOMDocument"""
    return SBOMDocument.from_dict(json.loads(s))