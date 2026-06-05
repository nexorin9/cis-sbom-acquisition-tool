# CIS SBOM Acquisition Tool

A toolchain for hospital Information Technology departments to collect SBOMs (Software Bills of Materials) from CIS (Clinical Information System) vendors such as HIS/EMR/Surgery/ICU/Blood Bank, and assess vulnerability exposure.

## Product Positioning

Provides hospital IT departments with a toolchain to request SBOMs from CIS vendors (HIS/EMR/Surgery/ICU/Blood Bank etc.), parse vendor-submitted SBOMs in CycloneDX/SPDX/Excel formats, match against local NVD/CNVD vulnerability databases, and output vulnerability reports with contract attachment templates.

**Target Role**: Hospital Information Technology Department

**Trigger Scenarios**:
- Procurement negotiation phase: Request SBOM from vendors and generate contract attachments
- Delivery acceptance phase: Validate vendor-submitted SBOM format compliance
- Operational vulnerability monitoring: Continuously track vulnerability exposure of入库 SBOMs

## Core Modules

| Module | Description |
|--------|-------------|
| M1 Contract Clause Generator | Generates contract attachments with SBOM delivery requirements (Word), supporting CycloneDX/SPDX/Excel (choose one) |
| M2 SBOM Parsing Engine | Parses CycloneDX JSON/XML, SPDX Tag:Value/JSON, Excel spreadsheets, unified output |
| M3 Vulnerability Matching Engine | Loads local vulnerability database, matches SBOM component versions with CVEs, outputs HTML/JSON reports |
| M4 Configuration Management Layer | Vendor ledger CRUD, SBOM record ledger, alert threshold configuration |
| M5 Access Layer | FastAPI REST API + Typer CLI dual entry points |

## Tech Stack

- Python 3.11+
- FastAPI (Web API)
- Typer (CLI)
- SQLAlchemy + SQLite (database)
- python-docx (Word document generation)
- cyclonedx-python-lib (CycloneDX parsing)
- spdx-tools (SPDX parsing)
- openpyxl (Excel parsing)
- Docker / docker-compose (containerized deployment)

## Quick Start

### Method 1: pip Installation

```bash
# 1. Install dependencies
pip install -e .

# 2. Configure environment variables
cp .env.example .env
# Edit .env, fill in DATABASE_URL and VULN_DB_PATH

# 3. Config file exists (config.yaml), edit as needed

# 4. Start service
uvicorn src.main:app --host 0.0.0.0 --port 8000

# 5. Verify service
curl -sS http://127.0.0.1:8000/health
```

### Method 2: Docker Deployment

```bash
# 1. Build image
docker build -t cis-sbom-acquisition-tool .

# 2. Start service
docker-compose up -d

# 3. Verify service
curl -f http://localhost:8000/health
```

### Dockerfile Build Verification

After successful build, verify the image:

```bash
# Verify image exists
docker images cis-sbom-acquisition-tool
# Expected output includes cis-sbom-acquisition-tool image

# Verify CLI is available inside image
docker run --rm cis-sbom-acquisition-tool cli --help
# Expected: show help information

# Verify Python version inside image
docker run --rm cis-sbom-acquisition-tool python --version
# Expected output: Python 3.11+

# Check image size (confirm dependencies installed)
docker images cis-sbom-acquisition-tool --format "{{.Size}}"
```

## Deployment

### Docker Compose Deployment (Recommended)

```bash
# 1. Start service
docker-compose up -d

# 2. Verify service health
curl -f http://localhost:8000/health
# Expected return: {"status":"ok","version":"1.0.0"}

# 3. View service logs
docker-compose logs -f

# 4. Stop service
docker-compose down
```

### Direct Deployment

```bash
# 1. Install dependencies
pip install -e .

# 2. Configuration
cp .env.example .env
# Edit DATABASE_URL and VULN_DB_PATH in .env

# 3. Start service
uvicorn src.main:app --host 0.0.0.0 --port 8000

# 4. Verify
curl -sS http://127.0.0.1:8000/health
```

### Verify Deployment

After deployment, verify the following endpoints:

| Endpoint | Description |
|----------|-------------|
| `GET /health` | Service liveness check |
| `GET /ready` | Service readiness check (database + vulnerability database) |
| `GET /metrics` | Prometheus metrics |
| `GET /docs` | Swagger UI API documentation |
| `GET /redoc` | ReDoc API documentation |
| `GET /openapi.json` | OpenAPI 3.0 Schema |

## Configuration

### Environment Variable Configuration

```bash
# Copy environment variable template
cp .env.example .env
# Edit .env, fill in DATABASE_URL and VULN_DB_PATH
```

`.env` key variables:

```env
DATABASE_URL=sqlite:///app/data/cis_sbom.db
VULN_DB_PATH=/app/vuln_db/cnvd_vulns.json
CVSS_WEIGHT_BUSINESS=1.0
WEBHOOK_URL=
API_KEY_PLACEHOLDER=your-api-key-here
```

### Configuration File

`config.yaml` already exists in project root, edit as needed. Main configuration items:

| Config Section | Description |
|----------------|-------------|
| `database.path` | SQLite database file path |
| `vuln_db.path` | Local vulnerability database JSON file path |
| `scoring.business_impact_weight` | Business impact weight (0.0~1.0) |
| `scoring.vendor_tiers` | Vendor tier weights (A/B/C three tiers) |
| `alerting.webhook_url` | Alert webhook address |

## API Usage

After service starts, access:

- Swagger UI: `http://127.0.0.1:8000/docs`
- ReDoc: `http://127.0.0.1:8000/redoc`

### Core Endpoints

```bash
# Health check
curl -sS http://127.0.0.1:8000/health

# Generate contract attachment
curl -sS -X POST http://127.0.0.1:8000/api/v1/contract/generate \
  -H "Content-Type: application/json" \
  -d '{"vendor_name":"Test Vendor","system_name":"Surgery System","system_type":"surgery"}' \
  -o contract.docx

# Parse SBOM
curl -sS -X POST http://127.0.0.1:8000/api/v1/sbom/parse \
  -F "file=@data/sample_cyclonedx.json"

# Vulnerability matching
curl -sS -X POST http://127.0.0.1:8000/api/v1/vuln/match \
  -H "Content-Type: application/json" \
  -d '{"sbom_document":{...},"vuln_db_path":"/app/vuln_db/cnvd_vulns.json"}'

# Vendor ledger CRUD
curl -sS http://127.0.0.1:8000/api/v1/vendors
```

## CLI Usage

After installation, run from any directory (`pip install -e .` makes `cli` command globally available):

```bash
# View help
cli --help

# Generate contract
cli contract generate-contract --vendor Test Vendor --system Surgery System --type surgery --output contract.docx

# Parse SBOM
cli sbom parse-sbom --input data/sample_cyclonedx.json --output parse_result.json

# Vulnerability matching
cli vuln match-vulns --sbom data/sample_cyclonedx.json --vuln-db data/sample_vuln_db.json --output report.html --format html

# Vendor management
cli vendor add VendorA HIS A-tier
cli vendor list

# Configuration management
cli config show
```

Or run Python script directly (when `pip install -e .` not executed):

```bash
python src/cli.py --help
python src/cli.py contract generate-contract --vendor Test Vendor --system Surgery System --type surgery --output contract.docx
```

## Ingest Synthetic Vulnerability Database

```bash
# Docker mode
docker cp data/sample_vuln_db.json <container_id>:/app/vuln_db/

# Direct mode
cp data/sample_vuln_db.json /path/to/your/vuln_db/
```

## Acceptance Criteria

```bash
# 1. Service health
curl -sS http://127.0.0.1:8000/health
# Expected return: {"status":"ok","version":"<version>"}

# 2. CLI readiness verification
cli contract generate-contract --help
# Expected: show help information for generate-contract command

# 3. Generate contract attachment
cli contract generate-contract --vendor Test Vendor --system Surgery System --type surgery --output /tmp/test_contract.docx
# Expected: file exists and non-empty

# 4. Parse SBOM
cli sbom parse-sbom --input data/sample_cyclonedx.json --output /tmp/parse_result.json
# Expected: output contains components list

# 5. Vulnerability matching
cli vuln match-vulns --sbom data/sample_cyclonedx.json --vuln-db data/sample_vuln_db.json --output /tmp/vuln_report.html --format html
# Expected: HTML report contains CVE-2021-44228 entry
```

## Project Structure

```
cis-sbom-acquisition-tool/
├── src/
│   ├── main.py              # FastAPI main application
│   ├── cli.py              # Typer CLI main entry
│   ├── config.py           # Configuration loading
│   ├── db/                  # Database layer
│   │   ├── database.py
│   │   └── models/
│   ├── models/              # Unified data models
│   ├── modules/
│   │   ├── m1_contract/    # Contract clause generator
│   │   ├── m2_parser/       # SBOM parsing engine
│   │   ├── m3_vuln_matcher/ # Vulnerability matching engine
│   │   └── m4_config_mgr/   # Configuration management layer
│   └── middleware/          # Middleware
├── data/                    # Synthetic sample data
├── tests/                   # Test suite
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

## Support the Author

If you find this project helpful, feel free to buy me a coffee! ☕

![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| Chain | Address |
|-------|---------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |
