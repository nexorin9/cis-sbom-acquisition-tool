"""
FastAPI 路由：SBOM 解析 API

POST /api/v1/sbom/parse - 解析 SBOM 文件（CycloneDX/SPDX/Excel）
"""

from __future__ import annotations

import json
import os
from typing import Optional

from fastapi import APIRouter, File, HTTPException, UploadFile, Form, Request
from fastapi.responses import JSONResponse

# 导入解析器模块
from src.modules.m2_parser.router import parse_sbom, UnsupportedFormatError

router = APIRouter(prefix="/api/v1/sbom", tags=["SBOM 解析"])

# 文件大小限制：50MB
MAX_FILE_SIZE = 50 * 1024 * 1024


@router.post("/parse")
async def parse_sbom_endpoint(
    request: Request,
    file: Optional[UploadFile] = File(None),
    json_body: Optional[str] = Form(None),
) -> JSONResponse:
    """
    解析 SBOM 文件（CycloneDX/SPDX/Excel）。

    支持三种输入方式：
    1. multipart/form-data with file: 上传 SBOM 文件
    2. multipart/form-data with json_body: 提交 JSON 字符串
    3. 直接 JSON body: application/json 格式的 SBOM 数据

    返回：
        {
            "document": {...},        # SBOMDocumentSchema
            "format": "cyclonedx",    # 格式
            "validation_report": {...}, # 校验报告
            "source_file": "xxx.json" # 来源文件
        }
    """
    try:
        content_bytes: Optional[bytes] = None
        source_file: Optional[str] = None

        # 处理文件上传
        if file is not None:
            # 读取文件内容
            content = await file.read()
            file_size = len(content)

            if file_size > MAX_FILE_SIZE:
                raise HTTPException(
                    status_code=400,
                    detail=f"文件大小 {file_size / (1024*1024):.1f}MB 超过 50MB 限制",
                )

            if file_size == 0:
                raise HTTPException(
                    status_code=400,
                    detail="上传文件为空",
                )

            content_bytes = content
            source_file = file.filename or "uploaded_file"

        # 处理 JSON body 表单字段
        elif json_body is not None:
            try:
                data = json.loads(json_body)
                content_bytes = json.dumps(data, ensure_ascii=False).encode("utf-8")
                source_file = "json_body"
            except json.JSONDecodeError as e:
                raise HTTPException(
                    status_code=422,
                    detail=f"JSON 解析失败：{str(e)}",
                )
        else:
            # 尝试直接读取 JSON body
            content_type = request.headers.get("content-type", "")

            if "application/json" in content_type:
                try:
                    body = await request.body()
                    if body:
                        # 尝试解析为 JSON
                        data = json.loads(body.decode("utf-8"))
                        content_bytes = json.dumps(data, ensure_ascii=False).encode("utf-8")
                        source_file = "json_body"
                    else:
                        raise HTTPException(
                            status_code=400,
                            detail="请求体为空",
                        )
                except json.JSONDecodeError as e:
                    raise HTTPException(
                        status_code=422,
                        detail=f"JSON 解析失败：{str(e)}",
                    )
            else:
                raise HTTPException(
                    status_code=400,
                    detail="必须提供 file 上传或 JSON body",
                )

        if content_bytes is None:
            raise HTTPException(
                status_code=400,
                detail="无法获取 SBOM 内容",
            )

        # 写入临时文件（解析器需要文件路径）
        import tempfile

        suffix = ".json"
        if source_file:
            _, ext = os.path.splitext(source_file)
            if ext in (".xml", ".xlsx", ".xls", ".spdx", ".spdx.tv"):
                suffix = ext

        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=suffix,
        ) as tmp:
            tmp.write(content_bytes)
            tmp_path = tmp.name

        try:
            # 调用解析器
            result = parse_sbom(tmp_path, content_bytes)

            # 返回结果
            return JSONResponse(
                content=result.to_dict(),
                media_type="application/json",
            )
        finally:
            # 清理临时文件
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    except UnsupportedFormatError as e:
        raise HTTPException(
            status_code=400,
            detail=f"不支持的 SBOM 格式：{e.format}，支持的格式：cyclonedx, spdx, excel",
        )
    except json.JSONDecodeError as e:
        raise HTTPException(
            status_code=422,
            detail=f"SBOM JSON 解析失败：{str(e)}",
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"内部错误：{str(e)}",
        )