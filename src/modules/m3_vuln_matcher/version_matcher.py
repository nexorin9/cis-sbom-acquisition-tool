"""M3 漏洞匹配引擎：版本范围匹配算法

实现语义化版本范围匹配算法（参考 packaging 库 parse_version），
判断给定组件版本是否落在漏洞影响范围内。
"""

from __future__ import annotations

from packaging import version as pkg_version
from packaging.specifiers import InvalidSpecifier, SpecifierSet

from .models import (
    AffectedComponent,
    VulnDB,
    VulnMatch,
)
from src.models.sbom import Component


def _parse_version(v: str):
    """解析版本字符串为 packaging.version.Version"""
    try:
        return pkg_version.parse(v)
    except pkg_version.InvalidVersion:
        # 回退到 "0.0.0" 便于排序，但不用于实际比较
        return pkg_version.Version("0.0.0")


def is_affected(component_version: str, affected: AffectedComponent) -> bool:
    """
    判断组件版本是否在漏洞影响范围内。

    支持的版本约束：
    - 单版本：version_start == version_end（如 == 2.14.0）
    - 范围：version_start ≤ version ≤ version_end
    - 开区间：version_start_exclude / version_end_exclude 标记排除边界

    算法：最小版本原则 —— 当版本字符串存在歧义时，
    假设最宽松的匹配（即取所有兼容版本中的最低）。

    Args:
        component_version: 组件的语义化版本字符串，如 "2.14.1-beta"
        affected: 受影响组件的版本范围定义

    Returns:
        True 如果组件版本落在受影响范围内
    """
    if not component_version:
        return False

    try:
        comp_v = pkg_version.parse(component_version)
    except pkg_version.InvalidVersion:
        # 无法解析的版本字符串，保守返回 False
        return False

    start = affected.version_start
    end = affected.version_end

    # 无边界约束时：全部版本均受影响（但通常这种情况不会出现）
    if not start and not end:
        return True

    # 仅上界
    if start and not end:
        try:
            start_v = pkg_version.parse(start)
        except pkg_version.InvalidVersion:
            return False

        if affected.version_start_exclude:
            return comp_v > start_v
        else:
            return comp_v >= start_v

    # 仅下界
    if not start and end:
        try:
            end_v = pkg_version.parse(end)
        except pkg_version.InvalidVersion:
            return False

        if affected.version_end_exclude:
            return comp_v < end_v
        else:
            return comp_v <= end_v

    # 双侧范围
    try:
        start_v = pkg_version.parse(start)
        end_v = pkg_version.parse(end)
    except pkg_version.InvalidVersion:
        return False

    lower_ok = comp_v > start_v if affected.version_start_exclude else comp_v >= start_v
    upper_ok = comp_v < end_v if affected.version_end_exclude else comp_v <= end_v

    return lower_ok and upper_ok


def match_components(
    components: list[Component], vuln_db: VulnDB
) -> list[VulnMatch]:
    """
    将 SBOM 组件列表与漏洞库进行匹配，返回所有匹配结果。

    Args:
        components: SBOM 组件列表
        vuln_db: 已加载的漏洞库

    Returns:
        VulnMatch 列表，按风险评分降序排列（由调用方排序）
    """
    results: list[VulnMatch] = []

    for comp in components:
        if not comp.name:
            continue

        # 查询该组件在漏洞库中的所有记录
        records = vuln_db.query_by_component(comp.name)
        if not records:
            continue

        for record in records:
            for aff in record.affected_components:
                # 组件名精确匹配（或不限定组件名）
                if aff.name and aff.name.lower() != comp.name.lower():
                    continue

                # 检查版本是否受影响
                if comp.version and aff.version_start is None and aff.version_end is None:
                    # 无版本约束 = 所有版本均受影响
                    match = True
                elif comp.version:
                    match = is_affected(comp.version, aff)
                else:
                    # 组件无版本信息，且漏洞有版本约束 → 无法判断
                    match = False

                if match:
                    vuln_match = VulnMatch(
                        cve_id=record.cve_id,
                        title=record.title,
                        component_name=comp.name,
                        matched_version=comp.version or "<unknown>",
                        cvss_score=record.cvss_score,
                        severity=record.get_severity(),
                        risk_score=0.0,  # 由 scorer.py 填充
                        published_date=record.published_date,
                        fixed_versions=record.fixed_versions,
                        references=record.references or [],
                    )
                    results.append(vuln_match)

    return results


__all__ = ["is_affected", "match_components"]