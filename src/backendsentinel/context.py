from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

CONTEXT_FILENAMES = ("backendsentinel.yaml", ".backendsentinel.yaml", "backendsentinel.yml")


class AuthModel(BaseModel):
    """How callers are expected to authenticate."""

    scheme: str = "bearer_jwt"  # bearer_jwt, session_cookie, api_key, m2m
    middleware: list[str] = Field(default_factory=list)
    public_routes: list[str] = Field(default_factory=list)
    admin_roles: list[str] = Field(default_factory=list)


class TenantModel(BaseModel):
    enforced: bool = False
    claim_field: str = "tenant_id"
    required_on_routes: list[str] = Field(default_factory=list)


class RepositoryContext(BaseModel):
    """Repository context / lightweight threat model (ZeroPath-style repository context)."""

    application_name: str | None = None
    summary: str | None = None
    sensitive_route_prefixes: list[str] = Field(default_factory=list)
    auth: AuthModel = Field(default_factory=AuthModel)
    tenant: TenantModel = Field(default_factory=TenantModel)
    trusted_webhook_providers: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


DEFAULT_SENSITIVE_PREFIXES = (
    "/admin",
    "/users",
    "/account",
    "/billing",
    "/settings",
    "/api/v",
    "/internal",
    "/export",
    "/delete",
)


def load_repository_context(root: Path) -> RepositoryContext | None:
    for name in CONTEXT_FILENAMES:
        path = root / name
        if not path.is_file():
            continue
        try:
            data: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError):
            return None
        if not isinstance(data, dict):
            return None
        return RepositoryContext.model_validate(data)
    return None


def sensitive_prefixes(ctx: RepositoryContext | None) -> tuple[str, ...]:
    if ctx and ctx.sensitive_route_prefixes:
        return tuple(ctx.sensitive_route_prefixes)
    return DEFAULT_SENSITIVE_PREFIXES


def is_public_route(path: str, ctx: RepositoryContext | None) -> bool:
    if path in ("/health", "/healthz", "/metrics", "/ready"):
        return True
    if not ctx:
        return False
    for pattern in ctx.auth.public_routes:
        if pattern == path:
            return True
        if pattern.endswith("*") and path.startswith(pattern[:-1]):
            return True
    return False