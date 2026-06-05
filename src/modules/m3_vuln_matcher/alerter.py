"""M3 漏洞匹配引擎：告警 Webhook stub

实现告警通知 Webhook stub，支持配置 URL 和告警级别阈值，触发 HTTP POST 通知。
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from typing import Optional

import httpx

from src.config import get_settings
from src.modules.m3_vuln_matcher.models import VulnMatch


def build_alert_payload(
    vendor_name: str,
    system_name: str,
    vuln_match: VulnMatch,
) -> dict:
    """
    构建告警 payload。

    Args:
        vendor_name: 厂商名称
        system_name: 系统名称
        vuln_match: 漏洞匹配结果

    Returns:
        告警 payload 字典
    """
    return {
        "vendor_name": vendor_name,
        "system_name": system_name,
        "cve_id": vuln_match.cve_id,
        "title": vuln_match.title,
        "component_name": vuln_match.component_name,
        "matched_version": vuln_match.matched_version,
        "risk_score": vuln_match.risk_score,
        "severity": vuln_match.severity,
        "cvss_score": vuln_match.cvss_score,
        "published_date": (
            vuln_match.published_date.isoformat()
            if vuln_match.published_date
            else None
        ),
        "fixed_versions": vuln_match.fixed_versions or [],
        "references": vuln_match.references,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


def should_alert(
    vuln_risk_score: float,
    threshold: Optional[float] = None,
) -> bool:
    """
    根据风险评分阈值判断是否需要告警。

    Args:
        vuln_risk_score: 加权风险评分
        threshold: 告警阈值（若为 None，则从配置读取 threshold_critical）

    Returns:
        True 表示需要告警
    """
    if threshold is None:
        settings = get_settings()
        threshold = settings.alerting.threshold_critical
    return vuln_risk_score >= threshold


def send_alert(
    webhook_url: str,
    alert_payload: dict,
    timeout: int = 10,
) -> bool:
    """
    发送告警到 Webhook URL（HTTP POST）。

    Args:
        webhook_url: Webhook 目标 URL
        alert_payload: 告警载荷字典
        timeout: HTTP 请求超时秒数

    Returns:
        True 表示发送成功（HTTP 200-299），False 表示失败
    """
    if not webhook_url or not webhook_url.startswith(("http://", "https://")):
        return False

    try:
        with httpx.Client(timeout=timeout) as client:
            response = client.post(
                webhook_url,
                json=alert_payload,
                headers={"Content-Type": "application/json"},
            )
            return 200 <= response.status_code < 300
    except Exception:
        # 任何异常（连接超时、解析错误等）均视为发送失败
        return False


def send_alert_with_retry(
    webhook_url: str,
    alert_payload: dict,
    retry_count: int = 3,
    timeout: int = 10,
) -> bool:
    """
    带重试的告警发送。

    Args:
        webhook_url: Webhook 目标 URL
        alert_payload: 告警载荷字典
        retry_count: 重试次数
        timeout: 每次请求的超时秒数

    Returns:
        True 表示任意一次成功，False 表示全部失败
    """
    for attempt in range(retry_count):
        if send_alert(webhook_url, alert_payload, timeout=timeout):
            return True
        # 简单退避：指数退避 0.1s, 0.2s, 0.4s ...
        if attempt < retry_count - 1:
            time.sleep(0.1 * (2 ** attempt))
    return False


def check_and_alert(
    vuln_matches: list[VulnMatch],
    vendor_name: str,
    system_name: str,
    webhook_url: Optional[str] = None,
    threshold: Optional[float] = None,
) -> int:
    """
    检查漏洞列表，对超过阈值的漏洞发送告警。

    Args:
        vuln_matches: 已评分的漏洞匹配结果列表
        vendor_name: 厂商名称（用于 payload）
        system_name: 系统名称（用于 payload）
        webhook_url: Webhook URL（若为 None，从配置读取）
        threshold: 告警阈值（若为 None，从配置读取）

    Returns:
        成功发送的告警数量
    """
    if webhook_url is None:
        settings = get_settings()
        webhook_url = settings.alerting.webhook_url or ""

    if not webhook_url:
        return 0

    sent_count = 0
    for vm in vuln_matches:
        if should_alert(vm.risk_score, threshold=threshold):
            payload = build_alert_payload(vendor_name, system_name, vm)
            if send_alert_with_retry(
                webhook_url,
                payload,
                retry_count=get_settings().alerting.retry_count,
                timeout=get_settings().alerting.timeout,
            ):
                sent_count += 1

    return sent_count


__all__ = [
    "build_alert_payload",
    "should_alert",
    "send_alert",
    "send_alert_with_retry",
    "check_and_alert",
]