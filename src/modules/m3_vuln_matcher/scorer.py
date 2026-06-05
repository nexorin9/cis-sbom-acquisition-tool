"""M3 漏洞匹配引擎：CVSS ×业务影响权重评分

实现漏洞优先级评分算法：CVSS 基础分 × 业务影响权重，输出排序后的漏洞列表。
风险等级分档：Critical（≥9）、High（7-9）、Medium（4-7）、Low（<4）。
"""

from __future__ import annotations

from typing import Optional

from src.modules.m3_vuln_matcher.models import VulnMatch


# 默认阈值（与 config.yaml scoring.risk_thresholds 对齐）
_DEFAULT_CRITICAL_THRESHOLD = 9.0
_DEFAULT_HIGH_THRESHOLD = 7.0
_DEFAULT_MEDIUM_THRESHOLD = 4.0

# 默认业务影响权重
_DEFAULT_BUSINESS_IMPACT_WEIGHT = 0.7

# 厂商分级权重
_VENDOR_TIER_WEIGHTS = {
    "A": 1.0,
    "B": 0.7,
    "C": 0.4,
}


def calc_risk_score(
    cvss_score: float,
    business_impact_weight: float = _DEFAULT_BUSINESS_IMPACT_WEIGHT,
    vendor_tier: Optional[str] = None,
) -> float:
    """
    计算加权风险评分。

    计算公式：risk_score = cvss_score * business_impact_weight * vendor_tier_weight

    Args:
        cvss_score: CVSS 基础评分（0.0-10.0）
        business_impact_weight: 业务影响权重（0.0-1.0），默认 0.7
        vendor_tier: 厂商分级（"A"/"B"/"C" 或 None），影响权重乘数

    Returns:
        加权风险评分（保留两位小数）
    """
    if cvss_score < 0 or cvss_score > 10:
        raise ValueError(f"CVSS 评分必须在 0.0-10.0 之间: {cvss_score}")

    if business_impact_weight < 0 or business_impact_weight > 1:
        raise ValueError(f"业务影响权重必须在 0.0-1.0 之间: {business_impact_weight}")

    # 厂商分级权重
    tier_weight = 1.0
    if vendor_tier is not None and vendor_tier in _VENDOR_TIER_WEIGHTS:
        tier_weight = _VENDOR_TIER_WEIGHTS[vendor_tier]

    raw_score = cvss_score * business_impact_weight * tier_weight
    return round(raw_score, 2)


def get_risk_level(risk_score: float) -> str:
    """
    根据加权风险评分返回风险等级。

    Args:
        risk_score: 加权风险评分

    Returns:
        风险等级：Critical / High / Medium / Low
    """
    if risk_score >= _DEFAULT_CRITICAL_THRESHOLD:
        return "Critical"
    elif risk_score >= _DEFAULT_HIGH_THRESHOLD:
        return "High"
    elif risk_score >= _DEFAULT_MEDIUM_THRESHOLD:
        return "Medium"
    else:
        return "Low"


def score_vuln_match(
    vuln_match: VulnMatch,
    business_impact_weight: float = _DEFAULT_BUSINESS_IMPACT_WEIGHT,
    vendor_tier: Optional[str] = None,
) -> VulnMatch:
    """
    为 VulnMatch 计算并填充 risk_score。

    Args:
        vuln_match: 漏洞匹配结果（risk_score 初始为 0.0）
        business_impact_weight: 业务影响权重
        vendor_tier: 厂商分级

    Returns:
        填充了 risk_score 的 VulnMatch 副本
    """
    risk_score = calc_risk_score(
        vuln_match.cvss_score,
        business_impact_weight,
        vendor_tier,
    )
    # 创建新实例以避免修改原对象
    scored = VulnMatch(
        cve_id=vuln_match.cve_id,
        title=vuln_match.title,
        component_name=vuln_match.component_name,
        matched_version=vuln_match.matched_version,
        cvss_score=vuln_match.cvss_score,
        severity=vuln_match.severity,
        risk_score=risk_score,
        published_date=vuln_match.published_date,
        fixed_versions=vuln_match.fixed_versions,
        references=vuln_match.references,
    )
    return scored


def score_vuln_matches(
    vuln_matches: list[VulnMatch],
    business_impact_weight: float = _DEFAULT_BUSINESS_IMPACT_WEIGHT,
    vendor_tier: Optional[str] = None,
) -> list[VulnMatch]:
    """
    为 VulnMatch 列表批量计算 risk_score。

    Args:
        vuln_matches: 漏洞匹配结果列表
        business_impact_weight: 业务影响权重
        vendor_tier: 厂商分级

    Returns:
        填充了 risk_score 的 VulnMatch 列表
    """
    return [score_vuln_match(vm, business_impact_weight, vendor_tier) for vm in vuln_matches]


def sort_vulns_by_risk(
    vuln_matches: list[VulnMatch],
    business_impact_weight: float = _DEFAULT_BUSINESS_IMPACT_WEIGHT,
    vendor_tier: Optional[str] = None,
) -> list[VulnMatch]:
    """
    对漏洞匹配结果按风险评分降序排序。

    Args:
        vuln_matches: 漏洞匹配结果列表
        business_impact_weight: 业务影响权重
        vendor_tier: 厂商分级

    Returns:
        按 risk_score 降序排列的 VulnMatch 列表
    """
    scored = score_vuln_matches(vuln_matches, business_impact_weight, vendor_tier)
    scored.sort(key=lambda x: x.risk_score, reverse=True)
    return scored


__all__ = [
    "calc_risk_score",
    "get_risk_level",
    "score_vuln_match",
    "score_vuln_matches",
    "sort_vulns_by_risk",
]