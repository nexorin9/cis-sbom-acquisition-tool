"""
M2 SBOM 解析引擎：CycloneDX 解析器

支持 CycloneDX 1.4/1.5 JSON 和 XML 格式，
提取组件列表、版本、许可证信息，输出统一 SBOMDocumentSchema。
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Optional

from src.models.sbom import (
    SBOMDocument,
    SBOMDocumentSchema,
    Component,
    build_purl,
)

# ---------------------------------------------------------------------------
# 内部类型
# ---------------------------------------------------------------------------


class CycloneDXValidationReport:
    """CycloneDX 格式校验报告"""

    def __init__(
        self,
        valid: bool,
        version: Optional[str] = None,
        format_type: Optional[str] = None,
        missing_fields: list[str] | None = None,
        warnings: list[str] | None = None,
    ):
        self.valid = valid
        self.version = version
        self.format_type = format_type or "cyclonedx"
        self.missing_fields = missing_fields or []
        self.warnings = warnings or []

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "version": self.version,
            "format": self.format_type,
            "missing_fields": self.missing_fields,
            "warnings": self.warnings,
        }


class ParseResult:
    """解析结果包装器"""

    def __init__(
        self,
        document: SBOMDocumentSchema,
        format: str,
        validation_report: CycloneDXValidationReport,
        source_file: Optional[str] = None,
    ):
        self.document = document
        self.format = format
        self.validation_report = validation_report
        self.source_file = source_file

    def to_dict(self) -> dict:
        return {
            "document": self.document.model_dump() if hasattr(self.document, "model_dump") else {},
            "format": self.format,
            "validation_report": self.validation_report.to_dict(),
            "source_file": self.source_file,
        }


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------

# CycloneDX 默认命名空间
_CDX_NS = "http://cyclonedx.org/schema/bom/1.5"


def _ns_tag(local_tag: str) -> str:
    """将本地标签名转换为带命名空间的完全限定名"""
    return f"{{{_CDX_NS}}}{local_tag}"


def _safe_text(element: ET.Element, tag: str, default: Optional[str] = None) -> Optional[str]:
    """从 XML 元素安全获取子元素文本（兼容命名空间）和 XML 属性"""
    # 先尝试子元素，再尝试命名空间子元素，最后尝试属性
    child = element.find(tag) or element.find(_ns_tag(tag))
    if child is not None:
        if child.text is not None:
            return child.text.strip()
        # 属性（XML 属性在 element.get() 中）
        val = child.get(tag)
        if val is not None:
            return val.strip()
    # 直接作为属性查找
    val = element.get(tag)
    if val is not None:
        return val.strip()
    return default


def _make_ns_path(path: str) -> str:
    """将相对路径转换为带命名空间的完全限定路径"""
    # 分割路径片段，给每个片段加上命名空间前缀
    segments = path.split("/")
    ns_segments = [_ns_tag(seg) for seg in segments]
    return "/".join(ns_segments)


def _find_all(element: ET.Element, path: str) -> list[ET.Element]:
    """查找所有匹配的子元素（兼容命名空间）"""
    # 无命名空间版本
    results = element.findall(path)
    # 带命名空间版本
    ns_path = _make_ns_path(path)
    results_ns = element.findall(ns_path)
    # 合并去重（保持顺序）
    seen = set()
    merged = []
    for r in results:
        rid = id(r)
        if rid not in seen:
            seen.add(rid)
            merged.append(r)
    for r in results_ns:
        rid = id(r)
        if rid not in seen:
            seen.add(rid)
            merged.append(r)
    return merged


def _find(element: ET.Element, path: str) -> Optional[ET.Element]:
    """查找单个子元素（兼容命名空间）"""
    found = element.find(path) or element.find(_make_ns_path(path))
    return found


def _extract_metadata_from_xml(root: ET.Element) -> dict:
    """从 CycloneDX XML 提取 metadata"""
    metadata: dict[str, object] = {}
    metadata_elem = _find(root, "metadata")
    if metadata_elem is None:
        return metadata

    # timestamp
    ts = _safe_text(metadata_elem, "timestamp")
    if ts:
        metadata["timestamp"] = ts

    # component (primary executable / app)
    comp_elem = _find(metadata_elem, "component")
    if comp_elem is not None:
        app_info: dict[str, object] = {}
        name_elem = _find(comp_elem, "name")
        if name_elem is not None and name_elem.text:
            app_info["name"] = name_elem.text.strip()
        version_elem = _find(comp_elem, "version")
        if version_elem is not None and version_elem.text:
            app_info["version"] = version_elem.text.strip()
        supplier_elem = _find(comp_elem, "supplier")
        if supplier_elem is not None and supplier_elem.text:
            app_info["supplier"] = supplier_elem.text.strip()
        if app_info:
            metadata["app"] = app_info

    # tools
    tools_elems = _find_all(metadata_elem, "tools")
    if tools_elems:
        tool_names = []
        for tools_elem in tools_elems:
            for tool_elem in _find_all(tools_elem, "tool"):
                name = _safe_text(tool_elem, "name")
                if name:
                    tool_names.append(name)
        if tool_names:
            metadata["tools"] = tool_names

    return metadata


def _extract_components_from_xml(root: ET.Element) -> list[Component]:
    """从 CycloneDX XML 提取 components"""
    components: list[Component] = []

    comps = _find_all(root, "components/component")
    comps += _find_all(root, "services/service")

    for comp_elem in comps:
        name = _safe_text(comp_elem, "name")
        if not name:
            continue

        version = _safe_text(comp_elem, "version")
        description = _safe_text(comp_elem, "description")

        # license
        license_elem = _find(comp_elem, "license-choices")
        license_val: Optional[str] = None
        if license_elem is not None:
            lc = _find(license_elem, "license-choice")
            if lc is not None:
                lic_elem = _find(lc, "license")
                if lic_elem is not None:
                    license_val = _safe_text(lic_elem, "id") or _safe_text(lic_elem, "name")

        # hashes：alg 是属性，content 是元素文本内容
        hashes: dict[str, str] = {}
        hashes_elem = _find(comp_elem, "hashes")
        if hashes_elem is not None:
            for hash_elem in _find_all(hashes_elem, "hash"):
                alg = _safe_text(hash_elem, "alg")
                # content 是 hash 元素的文本内容（如 <hash alg="SHA-256">abc123</hash>）
                content = hash_elem.text
                if alg and content:
                    hashes[alg.upper()] = content.strip().lower()

        # purl
        purl: Optional[str] = None
        for ext_elem in _find_all(comp_elem, "externalReferences/reference"):
            # type 是 XML 属性，不是子元素
            ref_type = ext_elem.get("type")
            if ref_type == "purl":
                purl = _safe_text(ext_elem, "url")
                break

        # group (namespace)
        group = _safe_text(comp_elem, "group")

        components.append(
            Component(
                name=name.strip(),
                version=version.strip() if version else None,
                license=license_val,
                purl=purl,
                hashes=hashes,
                description=description.strip() if description else None,
                group=group.strip() if group else None,
            )
        )

    return components


def _extract_metadata_from_json(data: dict) -> dict:
    """从 CycloneDX JSON 提取 metadata"""
    metadata: dict[str, object] = {}
    meta = data.get("metadata", {})
    if not meta:
        return metadata

    # timestamp
    ts = meta.get("timestamp")
    if ts:
        metadata["timestamp"] = ts

    # component
    comp = meta.get("component")
    if comp:
        app_info: dict[str, object] = {}
        if "name" in comp:
            app_info["name"] = comp["name"]
        if "version" in comp:
            app_info["version"] = comp["version"]
        supplier = comp.get("supplier", {})
        if isinstance(supplier, dict) and "name" in supplier:
            app_info["supplier"] = supplier["name"]
        elif isinstance(supplier, str):
            app_info["supplier"] = supplier
        if app_info:
            metadata["app"] = app_info

    # tools
    tools = meta.get("tools", [])
    if tools:
        tool_names = []
        for tool in tools:
            if isinstance(tool, dict):
                n = tool.get("name") or tool.get("vendor")
                if n:
                    tool_names.append(n)
            elif isinstance(tool, str):
                tool_names.append(tool)
        if tool_names:
            metadata["tools"] = tool_names

    return metadata


def _extract_components_from_json(data: dict) -> list[Component]:
    """从 CycloneDX JSON 提取 components"""
    components: list[Component] = []

    for comp in data.get("components", []):
        name = comp.get("name")
        if not name:
            continue

        version = comp.get("version")
        description = comp.get("description")

        # license
        license_val: Optional[str] = None
        lc = comp.get("license-choices") or comp.get("licenseChoice")
        if lc:
            # license-choices 可以是 list 或 dict
            if isinstance(lc, list):
                for _lc in lc:
                    if isinstance(_lc, dict):
                        choice = _lc.get("license-choice") or _lc.get("license")
                        if choice:
                            lic = choice.get("license") if isinstance(choice, dict) else choice
                            if isinstance(lic, dict):
                                license_val = lic.get("id") or lic.get("name")
                            elif isinstance(lic, str):
                                license_val = lic
                            if license_val:
                                break
            elif isinstance(lc, dict):
                choice = lc.get("license-choice") or lc.get("license")
                if choice:
                    lic = choice.get("license") if isinstance(choice, dict) else choice
                    if isinstance(lic, dict):
                        license_val = lic.get("id") or lic.get("name")
                    elif isinstance(lic, str):
                        license_val = lic

        # hashes：可能是 list [{"alg": ..., "content": ...}] 或 dict {"SHA-256": "..."}
        hashes: dict[str, str] = {}
        hashes_raw = comp.get("hashes", [])
        if isinstance(hashes_raw, dict):
            # dict 格式：{"SHA-256": "..."}
            for alg, content in hashes_raw.items():
                hashes[alg.upper()] = str(content).lower()
        elif isinstance(hashes_raw, list):
            # list 格式：[{"alg": "SHA-256", "content": "..."}]
            for h in hashes_raw:
                if isinstance(h, dict):
                    alg = h.get("alg", "")
                    content = h.get("content", "")
                    if alg and content:
                        hashes[alg.upper()] = content.lower()

        # purl
        purl = comp.get("purl")

        # group
        group = comp.get("group")

        components.append(
            Component(
                name=name.strip() if isinstance(name, str) else name,
                version=version.strip() if isinstance(version, str) else version,
                license=license_val,
                purl=purl,
                hashes=hashes,
                description=description.strip() if isinstance(description, str) else description,
                group=group.strip() if isinstance(group, str) else group,
            )
        )

    return components


def _validate_cyclonedx_json(data: dict) -> CycloneDXValidationReport:
    """校验 CycloneDX JSON 必填字段"""
    missing: list[str] = []
    warnings: list[str] = []

    if "bomFormat" not in data and "format" not in data:
        missing.append("bomFormat")

    version = data.get("specVersion") or data.get("specversion")
    if not version:
        missing.append("specVersion")

    # BOM-UUID / serialNumber
    if not data.get("serialNumber") and not data.get("bomFormat"):
        warnings.append("BOM 缺少 serialNumber / bomFormat，可能不符合规范")

    report = CycloneDXValidationReport(
        valid=len(missing) == 0,
        version=version,
        format_type="cyclonedx",
        missing_fields=missing,
        warnings=warnings,
    )
    return report


def _validate_cyclonedx_xml(root: ET.Element) -> CycloneDXValidationReport:
    """校验 CycloneDX XML 必填字段"""
    missing: list[str] = []
    warnings: list[str] = []

    # 检查 bom 元素（可能带命名空间前缀，如 {http://cyclonedx.org/schema/bom/1.5}bom）
    tag_local = root.tag.split("}")[-1] if "}" in root.tag else root.tag
    if tag_local != "bom":
        missing.append("根元素应为 <bom>")

    # specVersion
    spec = root.get("specVersion") or root.get("specversion")
    if not spec:
        missing.append("specVersion 属性")

    # serialNumber
    serial = root.get("serialNumber")
    if not serial:
        warnings.append("BOM 缺少 serialNumber 属性")

    report = CycloneDXValidationReport(
        valid=len(missing) == 0,
        version=spec,
        format_type="cyclonedx",
        missing_fields=missing,
        warnings=warnings,
    )
    return report


# ---------------------------------------------------------------------------
# 主解析函数
# ---------------------------------------------------------------------------


def parse_cyclonedx_json(content: str | dict, source_file: Optional[str] = None) -> ParseResult:
    """
    解析 CycloneDX JSON 格式。

    Args:
        content: JSON 字符串或已解析的 dict
        source_file: 来源文件名（用于溯源）

    Returns:
        ParseResult: 包含 SBOMDocumentSchema 和校验报告
    """
    if isinstance(content, str):
        data = json.loads(content)
    else:
        data = content

    validation = _validate_cyclonedx_json(data)

    # 提取 metadata
    metadata = _extract_metadata_from_json(data)

    # 提取 components
    components = _extract_components_from_json(data)

    # 构建文档
    doc = SBOMDocument(
        metadata=metadata,
        components=components,
        format="cyclonedx",
        source_file=source_file,
    )
    doc.deduplicate_components()

    schema = SBOMDocumentSchema.from_domain(doc)

    return ParseResult(
        document=schema,
        format="cyclonedx",
        validation_report=validation,
        source_file=source_file,
    )


def parse_cyclonedx_xml(content: str | ET.Element, source_file: Optional[str] = None) -> ParseResult:
    """
    解析 CycloneDX XML 格式。

    Args:
        content: XML 字符串或已解析的 ET.Element
        source_file: 来源文件名（用于溯源）

    Returns:
        ParseResult: 包含 SBOMDocumentSchema 和校验报告
    """
    if isinstance(content, str):
        root = ET.fromstring(content)
    else:
        root = content

    validation = _validate_cyclonedx_xml(root)

    # 提取 metadata
    metadata = _extract_metadata_from_xml(root)

    # 提取 components
    components = _extract_components_from_xml(root)

    # 构建文档
    doc = SBOMDocument(
        metadata=metadata,
        components=components,
        format="cyclonedx",
        source_file=source_file,
    )
    doc.deduplicate_components()

    schema = SBOMDocumentSchema.from_domain(doc)

    return ParseResult(
        document=schema,
        format="cyclonedx",
        validation_report=validation,
        source_file=source_file,
    )