# CIS SBOM Acquisition Tool

医院 CIS 子系统供应商 SBOM 采集与漏洞暴露面评估工具。

## 产品定位

为医院信息科提供向 HIS/EMR/手麻/ICU/输血等 CIS 厂商索取 SBOM 的工具链，解析供应商提交的 CycloneDX/SPDX/Excel 格式 SBOM，与本地 NVD/CNVD 漏洞库匹配，输出漏洞报告与合同附件模板。

**目标岗位**：医院信息科

**触发场景**：

- 采购谈判阶段：向供应商索要 SBOM 并生成合同附件
- 交付验收阶段：校验供应商提交的 SBOM 格式合规性
- 运营期漏洞监控：持续跟踪已入库 SBOM 的漏洞暴露面

## 核心模块

| 模块 | 说明 |
|------|------|
| M1 合同条款生成器 | 生成 SBOM 交付要求合同附件（Word），支持 CycloneDX/SPDX/Excel 三选一 |
| M2 SBOM 解析引擎 | 解析 CycloneDX JSON/XML、SPDX Tag:Value/JSON、Excel 手工表格，统一输出 |
| M3 漏洞匹配引擎 |加载本地漏洞库，匹配 SBOM 组件版本与 CVE，输出 HTML/JSON 报告 |
| M4 配置管理层 | 厂商台账 CRUD、SBOM 记录台账、告警阈值配置 |
| M5 接入层 | FastAPI REST API + Typer CLI 双入口 |

## 技术栈

- Python 3.11+
- FastAPI（Web API）
- Typer（CLI）
- SQLAlchemy + SQLite（数据库）
- python-docx（Word 文档生成）
- cyclonedx-python-lib（CycloneDX 解析）
- spdx-tools（SPDX 解析）
- openpyxl（Excel 解析）
- Docker / docker-compose（容器化部署）

## 快速开始

### 方式一：pip 安装

```bash
# 1. 安装依赖
pip install -e .

# 2. 配置环境变量
cp .env.example .env
# 编辑 .env，填入 DATABASE_URL 和 VULN_DB_PATH

# 3. 配置文件已存在（config.yaml），按需编辑

# 4. 启动服务
uvicorn src.main:app --host 0.0.0.0 --port 8000

# 5. 验证服务
curl -sS http://127.0.0.1:8000/health
```

### 方式二：Docker 部署

```bash
# 1. 构建镜像
docker build -t cis-sbom-acquisition-tool .

# 2. 启动服务
docker-compose up -d

# 3. 验证服务
curl -f http://localhost:8000/health
```

### Dockerfile 构建验证

构建成功后可验证镜像：

```bash
# 验证镜像存在
docker images cis-sbom-acquisition-tool
# 期望输出包含 cis-sbom-acquisition-tool 镜像

# 验证镜像内 CLI 可用
docker run --rm cis-sbom-acquisition-tool cli --help
# 期望显示帮助信息

# 验证镜像内 Python 版本
docker run --rm cis-sbom-acquisition-tool python --version
# 期望输出：Python 3.11+

# 查看镜像大小（确认依赖已安装）
docker images cis-sbom-acquisition-tool --format "{{.Size}}"
```

## 部署

### Docker Compose 部署（推荐）

```bash
# 1. 启动服务
docker-compose up -d

# 2. 验证服务健康
curl -f http://localhost:8000/health
# 期望返回：{"status":"ok","version":"1.0.0"}

# 3. 查看服务日志
docker-compose logs -f

# 4. 停止服务
docker-compose down
```

### 直接部署

```bash
# 1. 安装依赖
pip install -e .

# 2. 配置
cp .env.example .env
# 编辑 .env 中的 DATABASE_URL 和 VULN_DB_PATH

# 3. 启动服务
uvicorn src.main:app --host 0.0.0.0 --port 8000

# 4. 验证
curl -sS http://127.0.0.1:8000/health
```

### 验证部署

部署完成后可验证以下端点：

| 端点 | 说明 |
|------|------|
| `GET /health` | 服务存活检查 |
| `GET /ready` | 服务就绪检查（数据库+漏洞库） |
| `GET /metrics` | Prometheus 指标 |
| `GET /docs` | Swagger UI API 文档 |
| `GET /redoc` | ReDoc API 文档 |
| `GET /openapi.json` | OpenAPI 3.0 Schema |

## 配置

### 环境变量配置

```bash
# 复制环境变量模板
cp .env.example .env
# 编辑 .env，填入 DATABASE_URL 和 VULN_DB_PATH
```

`.env` 关键变量说明：

```env
DATABASE_URL=sqlite:///app/data/cis_sbom.db
VULN_DB_PATH=/app/vuln_db/cnvd_vulns.json
CVSS_WEIGHT_BUSINESS=1.0
WEBHOOK_URL=
API_KEY_PLACEHOLDER=your-api-key-here
```

### 配置文件

`config.yaml` 已存在于项目根目录，按需编辑。主要配置项：

| 配置节 | 说明 |
|--------|------|
| `database.path` | SQLite 数据库文件路径 |
| `vuln_db.path` | 本地漏洞库 JSON 文件路径 |
| `scoring.business_impact_weight` | 业务影响权重（0.0~1.0） |
| `scoring.vendor_tiers` | 厂商分级权重（A/B/C 三级） |
| `alerting.webhook_url` | 告警 Webhook 地址 |

## API 使用

服务启动后访问：

- Swagger UI：`http://127.0.0.1:8000/docs`
- ReDoc：`http://127.0.0.1:8000/redoc`

### 核心端点

```bash
# 健康检查
curl -sS http://127.0.0.1:8000/health

# 生成合同附件
curl -sS -X POST http://127.0.0.1:8000/api/v1/contract/generate \
  -H "Content-Type: application/json" \
  -d '{"vendor_name":"测试厂商","system_name":"手麻系统","system_type":"手麻"}' \
  -o contract.docx

# 解析 SBOM
curl -sS -X POST http://127.0.0.1:8000/api/v1/sbom/parse \
  -F "file=@data/sample_cyclonedx.json"

# 漏洞匹配
curl -sS -X POST http://127.0.0.1:8000/api/v1/vuln/match \
  -H "Content-Type: application/json" \
  -d '{"sbom_document":{...},"vuln_db_path":"/app/vuln_db/cnvd_vulns.json"}'

# 厂商台账 CRUD
curl -sS http://127.0.0.1:8000/api/v1/vendors
```

## CLI 使用

安装后在任意目录运行（`pip install -e .` 后 `cli` 命令全局可用）：

```bash
# 查看帮助
cli --help

# 生成合同
cli contract generate-contract --vendor 测试厂商 --system 手麻系统 --type 手麻 --output contract.docx

# 解析 SBOM
cli sbom parse-sbom --input data/sample_cyclonedx.json --output parse_result.json

# 漏洞匹配
cli vuln match-vulns --sbom data/sample_cyclonedx.json --vuln-db data/sample_vuln_db.json --output report.html --format html

# 厂商管理
cli vendor add 某厂商 HIS A级
cli vendor list

# 配置管理
cli config show
```

或直接运行 Python 脚本（未执行 `pip install -e .` 时）：

```bash
python src/cli.py --help
python src/cli.py contract generate-contract --vendor 测试厂商 --system 手麻系统 --type 手麻 --output contract.docx
```

## 摄入合成漏洞库

```bash
# Docker 模式
docker cp data/sample_vuln_db.json <container_id>:/app/vuln_db/

# 直接模式
cp data/sample_vuln_db.json /path/to/your/vuln_db/
```

## 验收闭环

```bash
# 1. 服务健康
curl -sS http://127.0.0.1:8000/health
# 期望返回：{"status":"ok","version":"<version>"}

# 2. CLI 就绪验证
cli contract generate-contract --help
# 期望显示 generate-contract 命令的帮助信息

# 3. 生成合同附件
cli contract generate-contract --vendor 测试厂商 --system 手麻系统 --type 手麻 --output /tmp/test_contract.docx
# 期望：文件存在且非空

# 4. 解析 SBOM
cli sbom parse-sbom --input data/sample_cyclonedx.json --output /tmp/parse_result.json
# 期望：输出包含 components 列表

# 5. 漏洞匹配
cli vuln match-vulns --sbom data/sample_cyclonedx.json --vuln-db data/sample_vuln_db.json --output /tmp/vuln_report.html --format html
# 期望：HTML 报告包含 CVE-2021-44228 条目
```

## 项目结构

```
cis-sbom-acquisition-tool/
├── src/
│   ├── main.py              # FastAPI 主应用
│   ├── cli.py # Typer CLI 主入口
│   ├── config.py # 配置加载
│   ├── db/                  # 数据库层
│   │   ├── database.py
│   │   └── models/
│   ├── models/              # 统一数据模型
│   ├── modules/
│   │   ├── m1_contract/    # 合同条款生成器
│   │   ├── m2_parser/      # SBOM 解析引擎
│   │   ├── m3_vuln_matcher/# 漏洞匹配引擎
│   │   └── m4_config_mgr/  # 配置管理层
│   └── middleware/          # 中间件
├── data/                    # 合成样例数据
├── tests/ # 测试套件
├── .env.example
├── config.yaml
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── README.md
```

## License

MIT

---

## 支持作者

如果您觉得这个项目对您有帮助，欢迎打赏支持！
Wechat:gdgdmp
![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| 币种 | 地址 |
|------|------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |