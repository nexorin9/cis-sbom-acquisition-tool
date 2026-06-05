"""
M1 合同条款生成器模块

提供 SBOM 交付要求合同附件的 Word 文档生成功能。
"""

from src.modules.m1_contract.template_builder import (
    ContractTemplate,
    render_contract,
)
from src.modules.m1_contract.validator import (
    ValidationConclusion,
    validate_vendor_reply,
    COMPLIANCE_LEVEL_A,
    COMPLIANCE_LEVEL_B,
    COMPLIANCE_LEVEL_C,
)

__all__ = [
    "ContractTemplate",
    "render_contract",
    "ValidationConclusion",
    "validate_vendor_reply",
    "COMPLIANCE_LEVEL_A",
    "COMPLIANCE_LEVEL_B",
    "COMPLIANCE_LEVEL_C",
]