from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    SUSPECTED = "suspected"


class RouteMethod(StrEnum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    ALL = "ALL"
    UNKNOWN = "UNKNOWN"


class CodeLocation(BaseModel):
    path: str
    line_start: int
    line_end: int | None = None
    snippet: str | None = None


class ApiRoute(BaseModel):
    method: RouteMethod
    path: str
    handler: str | None = None
    middleware: list[str] = Field(default_factory=list)
    location: CodeLocation
    authenticated: bool | None = None
    notes: list[str] = Field(default_factory=list)


class MiddlewareRef(BaseModel):
    name: str
    kind: str  # auth, tenant, rate-limit, cors, custom
    location: CodeLocation


class DataAccess(BaseModel):
    kind: str  # sql, nosql, orm
    operation: str | None = None
    raw_query: bool = False
    parameterized: bool | None = None
    location: CodeLocation


class DependencyRef(BaseModel):
    name: str
    version: str | None = None
    ecosystem: str  # npm, pip, go


class ApplicationArchitecture(BaseModel):
    root: str
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    routes: list[ApiRoute] = Field(default_factory=list)
    middleware: list[MiddlewareRef] = Field(default_factory=list)
    data_access: list[DataAccess] = Field(default_factory=list)
    dependencies: list[DependencyRef] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class FindingCategory(StrEnum):
    BROKEN_AUTH = "broken_authorization"
    INSECURE_ENDPOINT = "insecure_api_endpoint"
    SQL_INJECTION = "sql_injection"
    NOSQL_INJECTION = "nosql_injection"
    JWT = "jwt_implementation"
    TENANT_ISOLATION = "tenant_isolation"
    EXPOSED_SECRET = "exposed_secret"
    WEBHOOK = "webhook_verification"
    DEPENDENCY = "dependency_risk"
    BUSINESS_LOGIC = "business_logic"


class Remediation(BaseModel):
    summary: str
    patch_hint: str | None = None
    unified_diff: str | None = None


class Finding(BaseModel):
    id: str
    title: str
    category: FindingCategory
    severity: Severity
    confidence: Confidence
    description: str
    impact: str
    locations: list[CodeLocation] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    remediation: Remediation | None = None
    cwe: str | None = None
    owasp_api: str | None = None


class ScanResult(BaseModel):
    architecture: ApplicationArchitecture
    findings: list[Finding] = Field(default_factory=list)
    scan_mode: str = "deterministic"
    ai_investigation: str | None = None