"""API 认证中间件。

提供 API Key 与 JWT Bearer 认证（占位实现）。
豁免路由：/health、/ready、/metrics、/docs、/openapi.json。
"""

from __future__ import annotations

from typing import Callable

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

from src.config import get_settings

# ---------------------------------------------------------------------------
# 认证豁免路径
# ---------------------------------------------------------------------------

# 豁免认证的路径前缀（精确匹配用于 /health、/ready、/metrics，
# 前缀匹配用于 /docs、/openapi.json）
AUTH_EXEMPT_PATHS: frozenset[str] = frozenset({
    "/health",
    "/ready",
    "/metrics",
    "/docs",
    "/redoc",
    "/openapi.json",
})


def is_auth_exempt(path: str) -> bool:
    """判断路径是否豁免认证"""
    return path in AUTH_EXEMPT_PATHS


# ---------------------------------------------------------------------------
# API Key 认证
# ---------------------------------------------------------------------------

async def verify_api_key(request: Request) -> str | None:
    """验证 API Key。

    - 若请求不包含 X-API-Key 头，返回 None（继续尝试 JWT）
    - 若 Key 匹配，返回 "ok"
    - 若 Key 不匹配，返回 "invalid"
    """
    settings = get_settings()
    expected_key = settings.api.api_key

    api_key = request.headers.get("X-API-Key")
    if api_key is None:
        return None

    if api_key != expected_key:
        return "invalid"
    return "ok"


# ---------------------------------------------------------------------------
# JWT Bearer 认证（占位实现）
# ---------------------------------------------------------------------------


async def verify_jwt_bearer(request: Request) -> str | None:
    """验证 JWT Bearer Token（占位实现）。

    - 若请求不包含 Authorization 头，返回 None（视为未认证）
    - 若格式正确但解码失败，返回 "invalid"
    - 占位实现：不解码真实 Token，文档注明需接入真实 OIDC provider

    Returns:
        "ok" 若认证成功，None 若无 Authorization 头，"invalid" 若认证失败
    """
    auth_header = request.headers.get("Authorization")
    if auth_header is None:
        return None

    if not auth_header.startswith("Bearer "):
        return None

    token = auth_header[7:]  # 去掉 "Bearer " 前缀
    if not token:
        return "invalid"

    # -----------------------------------------------------------------------
    # 占位实现：不解码真实 Token
    # 文档注明：需接入真实 OIDC provider
    # -----------------------------------------------------------------------
    # TODO: 接入真实 OIDC provider（如 Keycloak、Auth0）
    # 真实实现应类似：
    #   from jose import jwt, JWTError
    #   settings = get_settings()
    #   try:
    #       payload = jwt.decode(
    #           token,
    #           settings.api.jwt.secret,
    #           algorithms=[settings.api.jwt.algorithm],
    #       )
    #       request.state.user = payload
    #   except JWTError:
    #       return "invalid"
    # -----------------------------------------------------------------------

    # 占位：若提供 "placeholder-token" 之外的任意非空 token，视作有效
    if token == "placeholder-token":
        return "invalid"

    # 对于任意其他非空 token，接受（占位行为）
    request.state.jwt_payload = {"sub": "placeholder-user", "token": token}
    return "ok"


# ---------------------------------------------------------------------------
# 认证中间件（组合 API Key + JWT）
# ---------------------------------------------------------------------------


class AuthMiddleware(BaseHTTPMiddleware):
    """认证中间件：优先验证 API Key，失败则尝试 JWT Bearer。

    豁免路径直接放行。
    """

    async def dispatch(self, request: Request, call_next: Callable):
        path = request.url.path

        # 豁免路径直接放行
        if is_auth_exempt(path):
            return await call_next(request)

        # -----------------------------------------------------------------------
        # 认证流程：API Key 优先，失败则尝试 JWT
        # -----------------------------------------------------------------------
        # 1. 尝试 API Key
        api_key_result = await verify_api_key(request)

        if api_key_result == "invalid":
            # API Key 无效，直接返回 401
            return JSONResponse(
                status_code=401,
                content={
                    "error": "无效的 API Key",
                    "detail": "请提供有效的 API Key（X-API-Key 头）",
                },
                headers={"WWW-Authenticate": "ApiKey"},
            )

        if api_key_result == "ok":
            # API Key 认证成功，放行
            return await call_next(request)

        # 2. API Key 未提供，尝试 JWT Bearer
        jwt_result = await verify_jwt_bearer(request)

        if jwt_result == "invalid":
            return JSONResponse(
                status_code=401,
                content={
                    "error": "无效的 JWT Token",
                    "detail": "占位实现：需接入真实 OIDC provider",
                },
                headers={"WWW-Authenticate": "Bearer"},
            )

        if jwt_result == "ok":
            # JWT 认证成功，放行
            return await call_next(request)

        # 3. 两者均未提供或无效，返回 401
        return JSONResponse(
            status_code=401,
            content={
                "error": "未认证",
                "detail": "请提供有效的 API Key（X-API-Key 头）或 JWT Bearer Token（Authorization 头）",
            },
            headers={"WWW-Authenticate": "ApiKey Bearer"},
        )


# ---------------------------------------------------------------------------
# 便捷函数（供其他模块调用）
# ---------------------------------------------------------------------------

def create_auth_middleware() -> AuthMiddleware:
    """创建认证中间件实例（延迟导入避免循环）"""
    from src.main import app
    return AuthMiddleware(app)