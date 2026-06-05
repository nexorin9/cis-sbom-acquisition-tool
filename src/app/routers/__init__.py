"""FastAPI 应用目录"""

from src.app.routers.sbom import router as sbom_router
from src.app.routers.contract import router as contract_router
from src.app.routers.vendor import router as vendor_router
from src.app.routers.sbom_record import router as sbom_record_router
from src.app.routers.config import router as config_router
from src.app.routers.vuln import router as vuln_router

__all__ = [
    "sbom_router",
    "contract_router",
    "vendor_router",
    "sbom_record_router",
    "config_router",
    "vuln_router",
]