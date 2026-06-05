"""M3 漏洞匹配引擎：漏洞数据模型与本地缓存"""

from __future__ import annotations

import json
from datetime import date, datetime
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class AffectedComponent(BaseModel):
    """受影响组件信息"""

    name: str = Field(..., description="组件名称")
    version_start: Optional[str] = Field(None, description="受影响版本起始（含）")
    version_end: Optional[str] = Field(None, description="受影响版本结束（含）")
    version_start_exclude: bool = Field(False, description="起始版本是否排除")
    version_end_exclude: bool = Field(False, description="结束版本是否排除")


class VulnRecord(BaseModel):
    """CVE/CNVD 漏洞记录数据模型"""

    cve_id: str = Field(..., description="CVE 或 CNVD 编号")
    title: str = Field(..., description="漏洞标题")
    cvss_score: float = Field(..., ge=0.0, le=10.0, description="CVSS 基础评分")
    cvss_vector: Optional[str] = Field(None, description="CVSS 向量字符串")
    published_date: Optional[date] = Field(None, description="漏洞发布时间")
    affected_components: list[AffectedComponent] = Field(
        ..., description="受影响组件列表"
    )
    fixed_versions: Optional[list[str]] = Field(None, description="修复版本列表")
    references: Optional[list[str]] = Field(default_factory=list, description="参考链接")
    description: Optional[str] = Field(None, description="漏洞描述")
    severity: Optional[str] = Field(None, description="严重等级：Critical/High/Medium/Low")

    @field_validator("cve_id")
    @classmethod
    def validate_cve_id(cls, v: str) -> str:
        upper = v.upper()
        if not (
            upper.startswith("CVE-")
            or upper.startswith("CNVD-")
            or upper.startswith("CNVC-")
        ):
            raise ValueError(f"无效的漏洞编号格式: {v}")
        return upper

    @field_validator("cvss_score")
    @classmethod
    def validate_cvss(cls, v: float) -> float:
        if not 0.0 <= v <= 10.0:
            raise ValueError(f"CVSS 评分必须在 0.0-10.0 之间: {v}")
        return v

    def get_severity(self) -> str:
        """根据 CVSS 评分自动计算严重等级"""
        if self.severity:
            return self.severity
        if self.cvss_score >= 9.0:
            return "Critical"
        elif self.cvss_score >= 7.0:
            return "High"
        elif self.cvss_score >= 4.0:
            return "Medium"
        else:
            return "Low"


class VulnMatch(BaseModel):
    """漏洞匹配结果"""

    cve_id: str
    title: str
    component_name: str
    matched_version: str
    cvss_score: float
    severity: str
    risk_score: float = Field(..., description="加权风险评分")
    published_date: Optional[date] = None
    fixed_versions: Optional[list[str]] = None
    references: list[str] = Field(default_factory=list)


class VulnDB:
    """本地漏洞库缓存类"""

    def __init__(self) -> None:
        self._records: dict[str, VulnRecord] = {}
        self._component_index: dict[str, set[str]] = {}  # component_name -> set of cve_ids

    def load_from_json(self, path: str | Path) -> int:
        """从 JSON 文件加载漏洞库，返回加载记录数"""
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"漏洞库文件不存在: {path}")

        with open(p, "r", encoding="utf-8") as f:
            raw = json.load(f)

        # 支持两种格式：直接是列表，或 {"vulnerabilities": [...]} 或 {"vulns": [...]}
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, dict):
            items = raw.get("vulnerabilities") or raw.get("vulns") or []
        else:
            raise ValueError(f"无法解析的漏洞库格式: {path}")

        count = 0
        for item in items:
            try:
                # 处理日期字段（可能是字符串）
                if isinstance(item.get("published_date"), str):
                    item["published_date"] = date.fromisoformat(item["published_date"])
                record = VulnRecord(**item)
                self._records[record.cve_id] = record
                self._reindex_component(record)
                count += 1
            except Exception:
                # 跳过无效记录但继续加载
                continue

        return count

    def _reindex_component(self, record: VulnRecord) -> None:
        """更新组件倒排索引"""
        for comp in record.affected_components:
            name_lower = comp.name.lower()
            if name_lower not in self._component_index:
                self._component_index[name_lower] = set()
            self._component_index[name_lower].add(record.cve_id)

    def query_by_component(self, name: str, version_range: tuple[str, str] | None = None) -> list[VulnRecord]:
        """按组件名查询漏洞记录，返回所有版本可能受影响的 CVE 列表"""
        name_lower = name.lower()
        if name_lower not in self._component_index:
            return []
        cve_ids = self._component_index[name_lower]
        return [self._records[cve_id] for cve_id in cve_ids if cve_id in self._records]

    def get_by_cve(self, cve_id: str) -> Optional[VulnRecord]:
        """根据 CVE ID 精确查询"""
        return self._records.get(cve_id.upper())

    def add_records(self, new_records: list[VulnRecord]) -> int:
        """增量添加记录，去重（相同 cve_id 只保留最新）"""
        count = 0
        for record in new_records:
            cve_upper = record.cve_id.upper()
            if cve_upper in self._records:
                # 如果新记录的 CVSS 评分更高则更新
                existing = self._records[cve_upper]
                if record.cvss_score > existing.cvss_score:
                    self._records[cve_upper] = record
                    count += 1
            else:
                self._records[cve_upper] = record
                self._reindex_component(record)
                count += 1
        return count

    def total_count(self) -> int:
        """返回漏洞库总记录数"""
        return len(self._records)

    def by_severity_count(self) -> dict[str, int]:
        """按严重等级分组统计"""
        counts: dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for record in self._records.values():
            sev = record.get_severity()
            if sev in counts:
                counts[sev] += 1
        return counts

    def get_all_cves(self) -> list[str]:
        """返回所有 CVE ID 列表"""
        return list(self._records.keys())

    def get_components(self) -> list[str]:
        """返回所有已知组件名列表"""
        return list(self._component_index.keys())


__all__ = [
    "AffectedComponent",
    "VulnRecord",
    "VulnMatch",
    "VulnDB",
]