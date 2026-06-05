"""运维端点：健康检查 /ready、存活 /health、Prometheus 指标 /metrics。"""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Response
from pydantic import BaseModel

from src.config import get_settings
from src.db.database import get_engine

# ---------------------------------------------------------------------------
# 全局指标状态（线程安全）
# ---------------------------------------------------------------------------

class _MetricsState:
    """进程内指标状态（单例，线程安全）"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sbom_parsed_total: int = 0
        self._vuln_matched_total: int = 0
        self._alert_sent_total: int = 0
        # (method, path, status_code) -> count
        self._request_counts: dict[tuple[str, str, int], int] = {}
        # (method, path, status_code) -> sum of durations
        self._request_durations: dict[tuple[str, str, int], list[float]] = {}

    def inc_sbom_parsed(self) -> None:
        with self._lock:
            self._sbom_parsed_total += 1

    def inc_vuln_matched(self) -> None:
        with self._lock:
            self._vuln_matched_total += 1

    def inc_alert_sent(self) -> None:
        with self._lock:
            self._alert_sent_total += 1

    def record_request(self, method: str, path: str, status_code: int, duration_s: float) -> None:
        key = (method, path, status_code)
        with self._lock:
            self._request_counts[key] = self._request_counts.get(key, 0) + 1
            # bucket for histogram (Prometheus default buckets: 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10)
            if self._request_durations.get(key) is None:
                self._request_durations[key] = []
            self._request_durations[key].append(duration_s)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "sbom_parsed_total": self._sbom_parsed_total,
                "vuln_matched_total": self._vuln_matched_total,
                "alert_sent_total": self._alert_sent_total,
                "request_counts": dict(self._request_counts),
                "request_durations": {k: list(v) for k, v in self._request_durations.items()},
            }


# 全局单例
_metrics_state = _MetricsState()


def get_metrics_state() -> _MetricsState:
    return _metrics_state


# 公共增量函数（供其他模块调用）
def inc_sbom_parsed() -> None:
    _metrics_state.inc_sbom_parsed()


def inc_vuln_matched() -> None:
    _metrics_state.inc_vuln_matched()


def inc_alert_sent() -> None:
    _metrics_state.inc_alert_sent()


# ---------------------------------------------------------------------------
# 路由
# ---------------------------------------------------------------------------

router = APIRouter(tags=["运维"])


class HealthResponse(BaseModel):
    status: str
    version: str


class ReadyResponse(BaseModel):
    db: str
    vuln_db: str


@router.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    """存活检查：返回状态和版本号"""
    return HealthResponse(status="ok", version="1.0.0")


@router.get("/ready", response_model=ReadyResponse)
async def ready() -> ReadyResponse | Response:
    """就绪检查：验证数据库连接和漏洞库文件是否存在"""
    # 1. 检查数据库连接
    db_status = "ok"
    try:
        from sqlalchemy import text
        engine = get_engine()
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"

    # 2. 检查漏洞库文件是否存在
    settings = get_settings()
    vuln_db_path = Path(settings.vuln_db.path)
    if not vuln_db_path.exists():
        vuln_db_status = "not_found"
    else:
        vuln_db_status = "ok"

    if db_status != "ok" or vuln_db_status != "ok":
        return Response(
            status_code=503,
            content='{"db":"' + db_status + '","vuln_db":"' + vuln_db_status + '"}',
            media_type="application/json",
        )

    return ReadyResponse(db=db_status, vuln_db=vuln_db_status)


# Prometheus histogram buckets (seconds)
PROMETHEUS_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


def _format_prometheus(state: dict[str, Any]) -> str:
    """将指标状态格式化为 Prometheus 文本格式"""
    lines: list[str] = []
    lines.append('# HELP sbom_parsed_total SBOM解析总次数')
    lines.append('# TYPE sbom_parsed_total counter')
    lines.append(f'sbom_parsed_total {state["sbom_parsed_total"]}')

    lines.append('# HELP vuln_matched_total 漏洞匹配总次数')
    lines.append('# TYPE vuln_matched_total counter')
    lines.append(f'vuln_matched_total {state["vuln_matched_total"]}')

    lines.append('# HELP alert_sent_total 告警发送总次数')
    lines.append('# TYPE alert_sent_total counter')
    lines.append(f'alert_sent_total {state["alert_sent_total"]}')

    # api_request_duration_seconds histogram
    lines.append('# HELP api_request_duration_seconds API请求耗时分布（秒）')
    lines.append('# TYPE api_request_duration_seconds histogram')
    for (method, path, _), durations in state["request_durations"].items():
        for bucket_bound in PROMETHEUS_BUCKETS:
            count_in_bucket = sum(1 for d in durations if d <= bucket_bound)
            labels = f'method="{method}",path="{path}",le="{bucket_bound}"'
            lines.append(f'api_request_duration_seconds_bucket{{{labels}}} {count_in_bucket}')
        # +Inf bucket
        labels_inf = f'method="{method}",path="{path}",le="+Inf"'
        lines.append(f'api_request_duration_seconds_bucket{{{labels_inf}}} {len(durations)}')
        # sum and count
        lines.append(f'api_request_duration_seconds_sum{{method="{method}",path="{path}"}} {sum(durations):.6f}')
        lines.append(f'api_request_duration_seconds_count{{method="{method}",path="{path}"}} {len(durations)}')

    return "\n".join(lines) + "\n"


@router.get("/metrics")
async def metrics() -> Response:
    """Prometheus 指标端点"""
    state = _metrics_state.snapshot()
    body = _format_prometheus(state)
    return Response(content=body, media_type="text/plain; charset=utf-8")