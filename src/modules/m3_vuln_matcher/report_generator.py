"""M3 漏洞匹配引擎：HTML 报告生成器

生成漏洞报告 HTML 页面，包含漏洞列表（按风险排序）、组件详情、修复建议。
报告语言：中文合规表述，禁止使用「有罪推定」等西式隐喻。
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from src.modules.m3_vuln_matcher.models import VulnMatch


def _severity_badge_css(severity: str) -> str:
    """根据严重等级返回对应的 CSS 样式类名"""
    mapping = {
        "Critical": "badge-critical",
        "High": "badge-high",
        "Medium": "badge-medium",
        "Low": "badge-low",
    }
    return mapping.get(severity, "badge-low")


def _risk_level_badge_css(risk_score: float) -> str:
    """根据风险评分返回 CSS 类名"""
    if risk_score >= 9.0:
        return "badge-critical"
    elif risk_score >= 7.0:
        return "badge-high"
    elif risk_score >= 4.0:
        return "badge-medium"
    else:
        return "badge-low"


def _build_summary_cards(vuln_matches: list[VulnMatch]) -> str:
    """构建摘要卡片 HTML"""
    total = len(vuln_matches)
    critical_count = sum(1 for vm in vuln_matches if vm.severity == "Critical")
    high_count = sum(1 for vm in vuln_matches if vm.severity == "High")
    medium_count = sum(1 for vm in vuln_matches if vm.severity == "Medium")
    low_count = sum(1 for vm in vuln_matches if vm.severity == "Low")

    return f"""
    <div class="summary-cards">
        <div class="card card-total">
            <div class="card-label">漏洞总数</div>
            <div class="card-value">{total}</div>
        </div>
        <div class="card card-critical">
            <div class="card-label">高危</div>
            <div class="card-value">{critical_count}</div>
        </div>
        <div class="card card-high">
            <div class="card-label">中危</div>
            <div class="card-value">{high_count}</div>
        </div>
        <div class="card card-medium">
            <div class="card-label">低危</div>
            <div class="card-value">{medium_count}</div>
        </div>
        <div class="card card-low">
            <div class="card-label">信息级</div>
            <div class="card-value">{low_count}</div>
        </div>
    </div>
    """


def _build_vuln_table(vuln_matches: list[VulnMatch]) -> str:
    """构建漏洞表格 HTML"""
    if not vuln_matches:
        return "<p class=\"no-data\">未发现匹配漏洞</p>"

    rows = []
    for vm in vuln_matches:
        # 修复建议
        fix_suggestion = _build_fix_suggestion(vm)
        # 风险评分保留两位小数
        risk_display = f"{vm.risk_score:.2f}"
        # 严重等级 badge
        severity_badge = f'<span class="badge {_severity_badge_css(vm.severity)}">{vm.severity}</span>'
        # CVSS
        cvss_display = f"{vm.cvss_score:.1f}"
        # 发布日期
        pub_date = vm.published_date.strftime("%Y-%m-%d") if vm.published_date else "未知"
        # 参考链接
        ref_links = ""
        if vm.references:
            first_ref = vm.references[0] if vm.references else ""
            ref_links = f'<a href="{first_ref}" target="_blank" title="{first_ref}">详情</a>'

        rows.append(f"""
        <tr>
            <td class="cve-id">{vm.cve_id}</td>
            <td>{vm.title or "未知"}</td>
            <td>{vm.component_name}</td>
            <td>{vm.matched_version}</td>
            <td class="cvss">{cvss_display}</td>
            <td class="risk-score">{risk_display}</td>
            <td>{severity_badge}</td>
            <td>{pub_date}</td>
            <td class="fix-suggestion">{fix_suggestion}</td>
            <td>{ref_links}</td>
        </tr>
        """)

    return f"""
    <table class="vuln-table">
        <thead>
            <tr>
                <th>CVE 编号</th>
                <th>漏洞标题</th>
                <th>组件名称</th>
                <th>受影响版本</th>
                <th>CVSS</th>
                <th>风险评分</th>
                <th>等级</th>
                <th>发布日期</th>
                <th>修复建议</th>
                <th>参考</th>
            </tr>
        </thead>
        <tbody>
            {"".join(rows)}
        </tbody>
    </table>
    """


def _build_fix_suggestion(vm: VulnMatch) -> str:
    """构建修复建议文本"""
    if vm.fixed_versions and len(vm.fixed_versions) > 0:
        fixed_ver = ", ".join(vm.fixed_versions)
        return f"升级至 {fixed_ver}"
    else:
        return "关注官方修复方案"


def generate_html_report(
    vuln_matches: list[VulnMatch],
    vendor_name: str,
    system_name: str,
    generated_at: Optional[datetime] = None,
) -> str:
    """
    生成漏洞报告 HTML 页面。

    Args:
        vuln_matches: 漏洞匹配结果列表（应已按风险评分降序排列）
        vendor_name: 厂商名称
        system_name: 系统名称
        generated_at: 报告生成时间（默认当前时间）

    Returns:
        HTML 字符串
    """
    if generated_at is None:
        generated_at = datetime.now()

    timestamp_str = generated_at.strftime("%Y-%m-%d %H:%M:%S")
    summary_cards = _build_summary_cards(vuln_matches)
    vuln_table = _build_vuln_table(vuln_matches)

    html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>漏洞暴露面评估报告 - {vendor_name} - {system_name}</title>
    <style>
        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
            background-color: #f5f7fa;
            color: #333;
            padding: 20px;
        }}
        .container {{
            max-width: 1400px;
            margin: 0 auto;
        }}
        .report-header {{
            background: linear-gradient(135deg, #005a9e 0%, #0077c8 100%);
            color: white;
            padding: 30px;
            border-radius: 8px 8px 0 0;
        }}
        .report-header h1 {{
            font-size: 22px;
            margin-bottom: 8px;
        }}
        .report-meta {{
            font-size: 14px;
            opacity: 0.9;
        }}
        .report-body {{
            background: white;
            padding: 30px;
            border-radius: 0 0 8px 8px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.08);
        }}
        .summary-cards {{
            display: flex;
            gap: 16px;
            margin-bottom: 30px;
            flex-wrap: wrap;
        }}
        .card {{
            flex: 1;
            min-width: 120px;
            padding: 20px;
            border-radius: 6px;
            text-align: center;
        }}
        .card-total {{ background: #e8f4fd; }}
        .card-critical {{ background: #fee; border: 1px solid #fcc; }}
        .card-high {{ background: #fff3e0; border: 1px solid #ffe0b2; }}
        .card-medium {{ background: #fff8e1; border: 1px solid #fff9c4; }}
        .card-low {{ background: #e8f5e9; border: 1px solid #c8e6c9; }}
        .card-label {{
            font-size: 13px;
            color: #666;
            margin-bottom: 8px;
        }}
        .card-value {{
            font-size: 28px;
            font-weight: bold;
        }}
        .card-critical .card-value {{ color: #d32f2f; }}
        .card-high .card-value {{ color: #e64a19; }}
        .card-medium .card-value {{ color: #f57c00; }}
        .card-low .card-value {{ color: #388e3c; }}
        .section-title {{
            font-size: 16px;
            font-weight: 600;
            color: #005a9e;
            margin-bottom: 16px;
            padding-bottom: 8px;
            border-bottom: 2px solid #e8f4fd;
        }}
        .vuln-table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 14px;
        }}
        .vuln-table th {{
            background: #f5f7fa;
            padding: 12px 8px;
            text-align: left;
            font-weight: 600;
            color: #333;
            border-bottom: 2px solid #ddd;
            white-space: nowrap;
        }}
        .vuln-table td {{
            padding: 10px 8px;
            border-bottom: 1px solid #eee;
            vertical-align: middle;
        }}
        .vuln-table tr:hover {{
            background-color: #f8fbff;
        }}
        .cve-id {{
            font-family: "Consolas", "Monaco", monospace;
            color: #005a9e;
            font-weight: 600;
        }}
        .cvss, .risk-score {{
            text-align: center;
            font-weight: 600;
        }}
        .badge {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 10px;
            font-size: 12px;
            font-weight: 600;
        }}
        .badge-critical {{ background: #ffebee; color: #c62828; }}
        .badge-high {{ background: #fff3e0; color: #e64a19; }}
        .badge-medium {{ background: #fff8e1; color: #f57c00; }}
        .badge-low {{ background: #e8f5e9; color: #388e3c; }}
        .fix-suggestion {{
            color: #666;
            font-size: 13px;
        }}
        .no-data {{
            text-align: center;
            padding: 40px;
            color: #999;
            font-size: 16px;
        }}
        .report-footer {{
            margin-top: 30px;
            padding-top: 20px;
            border-top: 1px solid #eee;
            display: flex;
            justify-content: space-between;
            align-items: center;
            font-size: 13px;
            color: #888;
        }}
        .footer-right {{
            text-align: right;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="report-header">
            <h1>漏洞暴露面评估报告</h1>
            <div class="report-meta">
                厂商：{vendor_name} &nbsp;|&nbsp; 系统：{system_name}
            </div>
        </div>
        <div class="report-body">
            <div class="section-title">评估摘要</div>
            {summary_cards}

            <div class="section-title">漏洞明细</div>
            {vuln_table}

            <div class="report-footer">
                <div>报告生成时间：{timestamp_str}</div>
                <div class="footer-right">
                    本报告由 CIS SBOM Acquisition Tool 自动生成<br>
                    仅供内部参考，请结合实际情况进行复核
                </div>
            </div>
        </div>
    </div>
</body>
</html>"""
    return html


def generate_json_report(
    vuln_matches: list[VulnMatch],
    vendor_name: str,
    system_name: str,
    generated_at: Optional[datetime] = None,
) -> dict:
    """
    生成漏洞报告 JSON 结构。

    Args:
        vuln_matches: 漏洞匹配结果列表
        vendor_name: 厂商名称
        system_name: 系统名称
        generated_at: 报告生成时间（默认当前时间）

    Returns:
        JSON 可序列化的字典
    """
    if generated_at is None:
        generated_at = datetime.now()

    total = len(vuln_matches)
    critical_count = sum(1 for vm in vuln_matches if vm.severity == "Critical")
    high_count = sum(1 for vm in vuln_matches if vm.severity == "High")
    medium_count = sum(1 for vm in vuln_matches if vm.severity == "Medium")
    low_count = sum(1 for vm in vuln_matches if vm.severity == "Low")

    vulns_serialized = []
    for vm in vuln_matches:
        vulns_serialized.append({
            "cve_id": vm.cve_id,
            "title": vm.title,
            "component_name": vm.component_name,
            "matched_version": vm.matched_version,
            "cvss_score": vm.cvss_score,
            "severity": vm.severity,
            "risk_score": round(vm.risk_score, 2),
            "published_date": vm.published_date.isoformat() if vm.published_date else None,
            "fixed_versions": vm.fixed_versions,
            "references": vm.references,
        })

    return {
        "report_type": "vulnerability_exposure_assessment",
        "vendor_name": vendor_name,
        "system_name": system_name,
        "generated_at": generated_at.isoformat(),
        "summary": {
            "total": total,
            "critical": critical_count,
            "high": high_count,
            "medium": medium_count,
            "low": low_count,
        },
        "vulnerabilities": vulns_serialized,
        "metadata": {
            "tool": "CIS SBOM Acquisition Tool",
            "version": "1.0.0",
        },
    }


__all__ = [
    "generate_html_report",
    "generate_json_report",
]