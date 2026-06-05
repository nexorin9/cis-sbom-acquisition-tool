# CIS SBOM Acquisition Tool - Dockerfile
# 医院CIS子系统供应商SBOM采集与漏洞暴露面评估工具

FROM python:3.11-slim

# 设置工作目录
WORKDIR /app

# 安装系统依赖（用于 spdx-tools 的 XML 处理）
RUN apt-get update && apt-get install -y --no-install-recommends \
    libxml2-dev \
    libxslt-dev \
    && rm -rf /var/lib/apt/lists/*

# 复制依赖文件并安装（利用 Docker 层缓存）
COPY requirements.txt .

# 安装 Python 依赖
RUN pip install --no-cache-dir -r requirements.txt

# 复制项目源代码
COPY src/ ./src/
COPY config.yaml .
COPY .env.example .

# 创建数据目录
RUN mkdir -p /app/data /app/vuln_db /app/logs

# 暴露端口
EXPOSE 8000

# 设置环境变量
ENV PYTHONPATH=/app
ENV DATABASE_URL=sqlite:///app/data/cis_sbom.db
ENV VULN_DB_PATH=/app/vuln_db/cnvd_vulns.json

# 健康检查
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import httpx; httpx.get('http://localhost:8000/health', timeout=5)" || exit 1

# 启动命令
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000"]