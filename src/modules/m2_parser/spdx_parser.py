"""
M2 SBOM 解析引擎：SPDX 解析器

支持 SPDX Tag:Value 和 JSON 格式，
提取组件列表、版本、许可证信息，输出统一 SBOMDocumentSchema。
"""

from __future__ import annotations

import json
from typing import Optional, Any

from src.models.sbom import (
    SBOMDocument,
    SBOMDocumentSchema,
    Component,
)


# ---------------------------------------------------------------------------
# 内部类型
# ---------------------------------------------------------------------------


class SPDXValidationReport:
    """SPDX 格式校验报告"""

    def __init__(
        self,
        valid: bool,
        version: Optional[str] = None,
        missing_fields: list[str] | None = None,
        warnings: list[str] | None = None,
    ):
        self.valid = valid
        self.version = version
        self.missing_fields = missing_fields or []
        self.warnings = warnings or []

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "version": self.version,
            "format": "spdx",
            "missing_fields": self.missing_fields,
            "warnings": self.warnings,
        }


class ParseResult:
    """解析结果包装器（SPDX 与 CycloneDX 共用）"""

    def __init__(
        self,
        document: SBOMDocumentSchema,
        format: str,
        validation_report: SPDXValidationReport,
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
# SPDX Tag:Value 行协议解析
# ---------------------------------------------------------------------------


def _parse_tag_value_line(line: str) -> tuple[str, str | None, str | None]:
    """
    解析单行 SPDX Tag:Value 协议行。

    SPDX Tag:Value 格式：TagName: Value（Tag 以冒号结尾）

    Returns:
        (tag, value, tail_tag)
    """
    line = line.rstrip("\r\n")
    if not line or line.startswith("#"):
        return ("", None, None)

    # 先找第一个冒号，分割 Tag 和 Value
    colon_idx = line.find(":")
    if colon_idx < 0:
        return ("", None, None)

    tag = line[:colon_idx].strip()
    value_part = line[colon_idx + 1 :].strip()
    value = value_part if value_part else None

    return (tag, value, None)


def _extract_spdx_packages_tagvalue(lines: list[str]) -> list[dict]:
    """
    从 SPDX Tag:Value 文本提取所有 Package 信息。

    状态机：在看到 PackageName 时开始一个 Package，碰到下一个 PackageName 或 DocumentName 时结束。
    """
    packages: list[dict] = []
    current: dict[str, Any] = {}
    in_package = False
    in_license = False
    license_lines: list[str] = []

    i = 0
    while i < len(lines):
        line = lines[i]
        line_stripped = line.strip()

        if not line_stripped or line_stripped.startswith("#"):
            i += 1
            continue

        tag, value, _ = _parse_tag_value_line(line)
        if not tag:
            i += 1
            continue

        # 开始新 Package
        if tag == "PackageName":
            if in_package and current.get("name"):
                packages.append(current)
            current = {}
            in_package = True
            in_license = False
            if value:
                current["name"] = value

        elif tag == "PackageVersion":
            if in_package and value:
                current["version"] = value

        elif tag == "PackageLicenseDeclared":
            if in_package and value:
                current["license"] = value

        elif tag == "PackageLicenseConcluded":
            if in_package and value:
                if "license" not in current:
                    current["license"] = value

        elif tag == "ExternalRef":
            if in_package and value:
                ref_parts = value.split()
                if len(ref_parts) >= 3 and ref_parts[0] == "PACKAGE-MANAGER" and ref_parts[1] == "purl":
                    current["purl"] = ref_parts[2]

        elif tag == "PackageDownloadLocation":
            if in_package and value:
                current["downloadLocation"] = value

        elif tag == "FilesAnalyzed":
            if in_package and value:
                current["filesAnalyzed"] = value.lower() == "true"

        elif tag == "PackageVerificationCode":
            pass

        elif tag == "PackageComment":
            if in_package and value:
                current["comment"] = value

        elif tag == "LicenseComments":
            if in_package and value:
                if not in_license:
                    current["licenseComment"] = value

        elif tag == "DocumentName":
            if current.get("name"):
                packages.append(current)
            current = {}
            in_package = False

        i += 1

    # 最后一个 Package
    if in_package and current.get("name"):
        packages.append(current)

    return packages


def _extract_spdx_packages_json(data: dict) -> list[dict]:
    """从 SPDX JSON 提取所有 Package 信息"""
    packages: list[dict] = []
    for pkg in data.get("packages", []):
        pkg_info: dict[str, Any] = {}

        # name
        name = pkg.get("name") or pkg.get("PackageName")
        if name:
            pkg_info["name"] = name

        # version
        version = pkg.get("versionInfo") or pkg.get("PackageVersion")
        if version:
            pkg_info["version"] = version

        # license
        license_val = (
            pkg.get("licenseDeclared")
            or pkg.get("PackageLicenseDeclared")
            or pkg.get("licenseConcluded")
            or pkg.get("PackageLicenseConcluded")
        )
        if license_val:
            pkg_info["license"] = license_val

        # purl from externalRefs
        for ref in pkg.get("externalRefs", []):
            if (
                ref.get("referenceType") == "purl"
                or ref.get("referenceType") == "PACKAGE-MANAGER"
            ):
                ref_comment = ref.get("referenceComment", "")
                if "purl" in ref_comment.lower():
                    pkg_info["purl"] = ref.get("referenceLocator", "")
                elif not pkg_info.get("purl"):
                    pkg_info["purl"] = ref.get("referenceLocator", "")
                break

        # download location
        dl = pkg.get("downloadLocation") or pkg.get("PackageDownloadLocation")
        if dl:
            pkg_info["downloadLocation"] = dl

        # comment
        comment = pkg.get("comment") or pkg.get("PackageComment")
        if comment:
            pkg_info["comment"] = comment

        if pkg_info.get("name"):
            packages.append(pkg_info)

    return packages


def _validate_spdx_tagvalue(data: dict, packages: list[dict]) -> SPDXValidationReport:
    """校验 SPDX Tag:Value 格式（字典格式，spdx-tools 输出）"""
    missing: list[str] = []
    warnings: list[str] = []

    version = data.get("spdxVersion") or data.get("spdxversion")
    if not version:
        missing.append("spdxVersion")

    data_license = data.get("dataLicense") or data.get("dataLicense")
    if not data_license:
        missing.append("dataLicense")

    spdx_id = data.get("spdxId") or data.get("SPDXID")
    if not spdx_id:
        missing.append("spdxId")

    if not packages:
        warnings.append("未找到任何 Package")

    return SPDXValidationReport(
        valid=len(missing) == 0,
        version=version,
        missing_fields=missing,
        warnings=warnings,
    )


def _validate_spdx_json(data: dict) -> SPDXValidationReport:
    """校验 SPDX JSON 格式"""
    missing: list[str] = []
    warnings: list[str] = []

    version = data.get("spdxVersion") or data.get("spdxversion")
    if not version:
        missing.append("spdxVersion")

    data_license = data.get("dataLicense") or data.get("dataLicense")
    if not data_license:
        missing.append("dataLicense")

    spdx_id = data.get("spdxId") or data.get("SPDXID")
    if not spdx_id:
        missing.append("spdxId")

    packages = data.get("packages", [])
    if not packages:
        warnings.append("未找到任何 Package")

    return SPDXValidationReport(
        valid=len(missing) == 0,
        version=version,
        missing_fields=missing,
        warnings=warnings,
    )


def _build_document_from_packages(
    packages: list[dict],
    metadata: dict,
    spdx_id: str | None,
    source_file: str | None,
) -> SBOMDocument:
    """从 Package 列表构建统一 SBOMDocument"""
    components: list[Component] = []

    for pkg in packages:
        name = pkg.get("name")
        if not name:
            continue

        comp = Component(
            name=name.strip() if isinstance(name, str) else name,
            version=pkg.get("version"),
            license=pkg.get("license"),
            purl=pkg.get("purl"),
            hashes={},  # SPDX 不直接携带 hash（由 build_purl 间接提供）
            description=pkg.get("comment") or pkg.get("licenseComment"),
            group=None,
        )
        components.append(comp)

    # metadata
    doc_metadata: dict[str, Any] = dict(metadata)
    if spdx_id:
        doc_metadata["spdxId"] = spdx_id

    doc = SBOMDocument(
        metadata=doc_metadata,
        components=components,
        format="spdx",
        source_file=source_file,
    )
    doc.deduplicate_components()
    return doc


# ---------------------------------------------------------------------------
# 主解析函数（使用 spdx-tools库）
# ---------------------------------------------------------------------------


def _try_parse_with_spdx_tools(
    content: str,
    content_type: str,
) -> tuple[Optional[SBOMDocument], Optional[dict], Optional[str]]:
    """
    尝试使用 spdx-tools 解析 SPDX 内容。

    Returns:
        (SBOMDocument, raw_data, error_msg) - 成功时 SBOMDocument 非 None，失败时 error_msg 非 None
    """
    try:
        from spdx import set_info # type: ignore
        from spdx.parsedocument import ParseUtilities # type: ignore

        # spdx-tools 2.x: spdx.parse import
        import importlib

        spec = importlib.util.find_spec("spdx")
        if spec is None or spec.loader is None:
            return None, None, "spdx-tools not installed"

        #尝试不同导入方式
        sbom_doc = None
        raw_data = None

        # 方式1: spdx.json
        try:
            import spdx.json as spdx_json

            parser_func = getattr(spdx_json, "load", None) or getattr(spdx_json, "from_json", None)
            if parser_func:
                raw_data = parser_func(content) if content_type == "json" else None
        except Exception:
            raw_data = None

        # 方式2: spdx.tagvalue
        if raw_data is None and content_type == "tagvalue":
            try:
                import spdx.tagvalue as spdx_tv

                parser_func = getattr(spdx_tv, "load", None)
                if parser_func:
                    raw_data = parser_func(content)
            except Exception:
                raw_data = None

        if raw_data is None:
            return None, None, "Could not parse with spdx-tools"

        # 提取 packages
        if isinstance(raw_data, dict):
            packages = _extract_spdx_packages_json(raw_data)
            metadata = raw_data.get("metadata", {}) or {}
            spdx_id = raw_data.get("spdxId") or raw_data.get("SPDXID")

            doc = _build_document_from_packages(
                packages, metadata, spdx_id, None
            )
            return doc, raw_data, None

        return None, None, "Unexpected spdx-tools output format"

    except ImportError:
        return None, None, "spdx-tools not available"
    except Exception as e:
        return None, None, f"spdx-tools parse error: {e}"


def parse_spdx_json(content: str | dict, source_file: Optional[str] = None) -> ParseResult:
    """
    解析 SPDX JSON 格式。

    Args:
        content: JSON 字符串或已解析的 dict
        source_file: 来源文件名（用于溯源）

    Returns:
        ParseResult: 包含 SBOMDocumentSchema 和校验报告
    """
    if isinstance(content, str):
        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            raise e
    else:
        data = content

    validation = _validate_spdx_json(data)

    # 提取 packages
    packages_data = _extract_spdx_packages_json(data)
    spdx_id = data.get("spdxId") or data.get("SPDXID")
    metadata = {
        "timestamp": data.get("creationInfo", {}).get("created")
        if isinstance(data.get("creationInfo"), dict)
        else None,
        "spdxVersion": data.get("spdxVersion"),
        "dataLicense": data.get("dataLicense"),
    }

    doc = _build_document_from_packages(packages_data, metadata, spdx_id, source_file)
    schema = SBOMDocumentSchema.from_domain(doc)

    return ParseResult(
        document=schema,
        format="spdx",
        validation_report=validation,
        source_file=source_file,
    )


def parse_spdx_tagvalue(content: str, source_file: Optional[str] = None) -> ParseResult:
    """
    解析 SPDX Tag:Value 格式。

    Args:
        content: Tag:Value 文本字符串
        source_file: 来源文件名（用于溯源）

    Returns:
        ParseResult: 包含 SBOMDocumentSchema 和校验报告
    """
    lines = content.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    # 先尝试 spdx-tools
    sbom_doc, raw_data, tool_error = _try_parse_with_spdx_tools(content, "tagvalue")

    if sbom_doc is not None:
        validation = SPDXValidationReport(
            valid=True,
            version=raw_data.get("spdxVersion") if raw_data else None,
        )
        schema = SBOMDocumentSchema.from_domain(sbom_doc)
        return ParseResult(
            document=schema,
            format="spdx",
            validation_report=validation,
            source_file=source_file,
        )

    # 降级：纯 Python 解析
    packages_data = _extract_spdx_packages_tagvalue(lines)

    # 尝试从 spdx-tools 错误信息中提取 version
    version = None
    for line in lines:
        if line.strip().startswith("SPDXVersion:"):
            parts = line.split(None, 1)
            if len(parts) > 1:
                version = parts[1]
            break

    data_license = None
    for line in lines:
        if line.strip().startswith("DataLicense:"):
            parts = line.split(None, 1)
            if len(parts) > 1:
                data_license = parts[1]
            break

    spdx_id = None
    for line in lines:
        if line.strip().startswith("SPDXID:"):
            parts = line.split(None, 1)
            if len(parts) > 1:
                spdx_id = parts[1]
            break

    data_for_validation = {
        "spdxVersion": version,
        "dataLicense": data_license,
        "SPDXID": spdx_id,
    }

    validation = _validate_spdx_tagvalue(data_for_validation, packages_data)

    metadata: dict[str, Any] = {
        "spdxVersion": version,
        "dataLicense": data_license,
    }

    doc = _build_document_from_packages(packages_data, metadata, spdx_id, source_file)
    schema = SBOMDocumentSchema.from_domain(doc)

    return ParseResult(
        document=schema,
        format="spdx",
        validation_report=validation,
        source_file=source_file,
    )