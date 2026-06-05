"""
M1 合同条款生成器：Word 模板与渲染

使用 python-docx 生成 SBOM 交付要求合同附件 Word 文档，
包含条款说明、填写指南、违约责任。
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Optional

from docx import Document
from docx.shared import Pt, RGBColor, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn

# 工具版本号
TOOL_VERSION = "1.0.0"


# ---------------------------------------------------------------------------
# 数据模型
# ---------------------------------------------------------------------------


class ContractTemplate:
    """合同模板数据模型"""

    def __init__(
        self,
        vendor_name: str,
        system_name: str,
        system_type: str,
        delivery_date: Optional[str] = None,
        compliance_level: str = "B",
    ):
        self.vendor_name = vendor_name
        self.system_name = system_name
        self.system_type = system_type
        self.delivery_date = delivery_date or _default_delivery_date()
        self.compliance_level = compliance_level  # A/B/C

    def to_dict(self) -> dict:
        return {
            "vendor_name": self.vendor_name,
            "system_name": self.system_name,
            "system_type": self.system_type,
            "delivery_date": self.delivery_date,
            "compliance_level": self.compliance_level,
        }


def _default_delivery_date() -> str:
    """默认交付日期：自签署日起30天后"""
    from datetime import timedelta

    d = datetime.now() + timedelta(days=30)
    return d.strftime("%Y-%m-%d")


# ---------------------------------------------------------------------------
# 合同文档渲染
# ---------------------------------------------------------------------------


def render_contract(
    vendor_name: str,
    system_name: str,
    system_type: str,
    output_path: str,
    delivery_date: Optional[str] = None,
    compliance_level: str = "B",
) -> str:
    """
    生成 SBOM 交付要求合同附件 Word 文档。

    Args:
        vendor_name: 供应商名称
        system_name: 系统名称（如"手麻系统"）
        system_type: 系统类型（his/emr/手麻/icu/输血）
        output_path: 输出 .docx 文件路径
        delivery_date: 交付截止日期（YYYY-MM-DD），默认30天后
        compliance_level: 合规等级（A/B/C）

    Returns:
        输出文件的绝对路径
    """
    doc = Document()

    # 设置默认字体（宋体）
    style = doc.styles["Normal"]
    style.font.name = "宋体"
    style.font.size = Pt(11)
    style._element.rPr.rFonts.set(qn("w:eastAsia"), "宋体")

    # ===================== 标题 =====================
    title = doc.add_heading("SBOM 交付要求合同附件", level=1)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER

    # ===================== 合同编号与日期 =====================
    para = doc.add_paragraph()
    para.add_run("合同编号：").bold = True
    para.add_run(f"SBOM-{datetime.now().strftime('%Y%m%d')}-{vendor_name[:4]}")
    para.alignment = WD_ALIGN_PARAGRAPH.RIGHT

    para = doc.add_paragraph()
    para.add_run("签署日期：").bold = True
    para.add_run(datetime.now().strftime("%Y-%m-%d"))
    para.alignment = WD_ALIGN_PARAGRAPH.RIGHT

    doc.add_paragraph()  # 空行

    # ===================== 甲乙双方 =====================
    doc.add_heading("一、甲乙双方", level=2)

    para = doc.add_paragraph()
    para.add_run("甲方（采购方）：").bold = True
    para.add_run("某医院信息科")

    para = doc.add_paragraph()
    para.add_run("乙方（供应商）：").bold = True
    para.add_run(vendor_name)

    para = doc.add_paragraph()
    para.add_run("系统名称：").bold = True
    para.add_run(system_name)

    para = doc.add_paragraph()
    para.add_run("系统类型：").bold = True
    para.add_run(_format_system_type(system_type))

    doc.add_paragraph()

    # ===================== SBOM 条款摘要 =====================
    doc.add_heading("二、CISA SBOM 条款摘要", level=2)

    intro = doc.add_paragraph(
        "根据 CISA（网络安全与基础设施安全局）关于软件物料清单（SBOM）的建议，"
        "乙方须向甲方提供所交付软件产品的 SBOM，包含以下要素："
    )

    items = [
        "组件清单：列出所有第三方组件、开源库及其版本信息",
        "依赖关系：描述组件间的依赖与调用关系",
        "许可证信息：标注每个组件的许可证类型",
        "漏洞情报：提供已知漏洞的修复版本信息",
        "溯源能力：支持对供应链风险的追踪与处置",
    ]
    for item in items:
        doc.add_paragraph(item, style="List Bullet")

    doc.add_paragraph()

    # ===================== 交付物清单 =====================
    doc.add_heading("三、交付物清单", level=2)

    para = doc.add_paragraph()
    para.add_run("交付内容：").bold = True
    para.add_run(
        "乙方须在合同约定的交付时间内，向甲方提供以下 SBOM 相关材料："
    )

    delivery_items = [
        f"SBOM 文档（{system_name}系统软件物料清单）",
        "组件漏洞匹配报告（如有已知高危漏洞）",
        "乙方签署的 SBOM 真实性承诺函",
    ]
    for item in delivery_items:
        doc.add_paragraph(item, style="List Bullet")

    para = doc.add_paragraph()
    para.add_run("交付格式要求：").bold = True
    para.add_run("SBOM 须采用以下任一格式提交（优先顺序）：")

    format_items = [
        "CycloneDX JSON（推荐，业界标准）",
        "SPDX JSON 或 Tag:Value",
        "Excel 手工填写表格（如厂商暂无工具支持）",
    ]
    for item in format_items:
        doc.add_paragraph(item, style="List Bullet")

    para = doc.add_paragraph()
    para.add_run("交付时间节点：").bold = True
    para.add_run(f"乙方须在 {delivery_date or _default_delivery_date()} 前完成 SBOM 交付。")

    doc.add_paragraph()

    # ===================== 填写指南 =====================
    doc.add_heading("四、SBOM 填写指南", level=2)

    para = doc.add_paragraph(
        "乙方可根据自身技术能力，选择以下任一方式生成符合要求的 SBOM："
    )

    # 4.1 CycloneDX
    doc.add_heading("4.1 CycloneDX 格式（推荐）", level=3)
    cb_items = [
        "工具支持：cyclonedx-python-lib（Python）、CycloneDX CLI（Java/Node）",
        "输出示例：cyclonedx-py -o sbom.json",
        "版本要求：支持 CycloneDX 1.4/1.5",
        "必填字段：metadata.component.name、components[].name、components[].version",
    ]
    for item in cb_items:
        doc.add_paragraph(item, style="List Bullet")

    # 4.2 SPDX
    doc.add_heading("4.2 SPDX 格式", level=3)
    spdx_items = [
        "工具支持：spdx-tools（Java）、spdx（Python）",
        "输出示例：java -jar spdx-tools.jar -d Example.spdx",
        "版本要求：支持 SPDX 2.3",
        "必填字段：SPDXVersion、DataLicense、SPDXID、packageName",
    ]
    for item in spdx_items:
        doc.add_paragraph(item, style="List Bullet")

    # 4.3 Excel
    doc.add_heading("4.3 Excel 手工表格", level=3)
    excel_items = [
        "适用场景：厂商暂无自动化工具支持 SBOM 生成",
        "表格要求：须包含【组件名称】【版本】【许可证】【供应商】【描述】五列",
        "填写说明：每行一个组件，不得留空；版本列填写实际版本号而非范围",
        "示例列名：组件名/版本/许可证类型/厂商/描述（允许中文列名）",
    ]
    for item in excel_items:
        doc.add_paragraph(item, style="List Bullet")

    doc.add_paragraph()

    # ===================== 违约条款 =====================
    doc.add_heading("五、违约责任", level=2)

    para = doc.add_paragraph(
        "若乙方未能在约定时间内提交符合要求的 SBOM，甲方有权采取以下措施："
    )

    breach_items = [
        f"整改期限：自交付截止日起 {compliance_level_map(compliance_level)} 个自然日内完成整改",
        "暂停付款：暂停与本合同相关的款项支付，直至 SBOM 交付合规",
        "合同追责：若因乙方未提供 SBOM 导致甲方系统存在已知漏洞且引发安全事件，"
        "由乙方承担相应赔偿责任",
        "替换权利：甲方有权选择替换供应商或要求乙方提供等效替代方案",
    ]
    for item in breach_items:
        doc.add_paragraph(item, style="List Bullet")

    doc.add_paragraph()

    # ===================== 签署栏 =====================
    doc.add_heading("六、签署确认", level=2)

    para = doc.add_paragraph(
        "乙方确认已阅读并理解本 SBOM 交付要求，承诺按上述条款交付相关材料。"
    )

    doc.add_paragraph()
    doc.add_paragraph()

    # 签署表格
    table = doc.add_table(rows=4, cols=2)
    table.style = "Table Grid"

    row_data = [
        ("甲方（采购方）签署：", "乙方（供应商）签署："),
        ("签署人：", "签署人："),
        ("日期：", "日期："),
        ("公章：", "公章："),
    ]
    for i, (left, right) in enumerate(row_data):
        cell_l = table.rows[i].cells[0]
        cell_r = table.rows[i].cells[1]
        cell_l.text = left
        cell_r.text = right

    doc.add_paragraph()

    # ===================== 元数据页脚 =====================
    footer_para = doc.add_paragraph()
    footer_para.add_run("生成时间：").bold = True
    footer_para.add_run(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    footer_para.alignment = WD_ALIGN_PARAGRAPH.RIGHT

    footer_para2 = doc.add_paragraph()
    footer_para2.add_run("工具版本：").bold = True
    footer_para2.add_run(f"cis-sbom-acquisition-tool v{TOOL_VERSION}")
    footer_para2.alignment = WD_ALIGN_PARAGRAPH.RIGHT

    # ===================== 保存 =====================
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    doc.save(output_path)
    return os.path.abspath(output_path)


def _format_system_type(system_type: str) -> str:
    """格式化系统类型为中文全称"""
    type_map = {
        "his": "医院信息系统（HIS）",
        "emr": "电子病历系统（EMR）",
        "手麻": "手术麻醉信息系统",
        "icu": "重症监护信息系统（ICU）",
        "输血": "输血管理系统",
        "lis": "检验信息系统（LIS）",
        "ris": "影像信息系统（RIS）",
        "pacs": "医学影像存储与通信系统（PACS）",
    }
    return type_map.get(system_type.lower(), system_type)


def compliance_level_map(level: str) -> int:
    """将合规等级映射为整改天数"""
    mapping = {"A": 7, "B": 14, "C": 30}
    return mapping.get(level.upper(), 14)