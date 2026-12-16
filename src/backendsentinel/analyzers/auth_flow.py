from __future__ import annotations

from backendsentinel.context import (
    RepositoryContext,
    is_public_route,
    sensitive_prefixes,
)
from backendsentinel.models import (
    ApplicationArchitecture,
    Confidence,
    Finding,
    FindingCategory,
    Remediation,
    Severity,
)


def _repo_context(arch: ApplicationArchitecture) -> RepositoryContext | None:
    raw = arch.metadata.get("repository_context")
    if not raw:
        return None
    return RepositoryContext.model_validate(raw)


def analyze(arch: ApplicationArchitecture, file_texts: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    ctx = _repo_context(arch)
    prefixes = sensitive_prefixes(ctx)
    has_auth_mw = any(m.kind == "auth" for m in arch.middleware)
    if ctx and ctx.auth.middleware:
        has_auth_mw = True

    for route in arch.routes:
        if is_public_route(route.path, ctx):
            continue
        if route.authenticated is True:
            continue
        sensitive = any(frag in route.path.lower() for frag in prefixes)
        if route.authenticated is False and sensitive:
            findings.append(_unauthenticated_sensitive(route, has_auth_mw))
        elif route.authenticated is None and sensitive and not has_auth_mw:
            findings.append(_unknown_auth_sensitive(route))

    findings.extend(_idor_heuristics(arch, file_texts))
    return findings


def _unauthenticated_sensitive(route, has_auth_mw: bool) -> Finding:
    return Finding(
        id="",
        title=f"Sensitive route declared without authentication: {route.method} {route.path}",
        category=FindingCategory.INSECURE_ENDPOINT,
        severity=Severity.HIGH,
        confidence=Confidence.LIKELY,
        description=(
            "The route handles a sensitive URL prefix but is registered without an "
            "authentication guard in the same declaration chain."
        ),
        impact="Unauthenticated callers may read or modify protected resources (broken authentication).",
        locations=[route.location],
        evidence=[
            f"Path matches sensitive prefix: {route.path}",
            "Route marked or inferred as unauthenticated",
            f"Project has global auth middleware: {has_auth_mw}",
        ],
        remediation=Remediation(
            summary="Apply authentication middleware or a dependency before the handler runs.",
            patch_hint=(
                "Chain `authenticate` / `Depends(get_current_user)` on this route or "
                "mount the router behind an authenticated parent."
            ),
        ),
        cwe="CWE-306",
        owasp_api="API2:2023 Broken Authentication",
    )


def _unknown_auth_sensitive(route) -> Finding:
    return Finding(
        id="",
        title=f"Authorization unclear on sensitive route: {route.method} {route.path}",
        category=FindingCategory.BROKEN_AUTH,
        severity=Severity.MEDIUM,
        confidence=Confidence.SUSPECTED,
        description=(
            "Sensitive API surface was discovered but BackendSentinel could not tie it "
            "to an authentication or authorization guard."
        ),
        impact="Missing or inconsistent auth checks are a common source of IDOR and privilege escalation.",
        locations=[route.location],
        evidence=["No auth middleware reference on route", "No project-level auth middleware detected"],
        remediation=Remediation(
            summary="Document and enforce authentication for this route; add automated tests for anonymous access.",
        ),
        cwe="CWE-862",
        owasp_api="API5:2023 Broken Function Level Authorization",
    )


def _idor_heuristics(arch: ApplicationArchitecture, file_texts: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    needles = (
        "findById(req.params",
        "find_by_id(request.",
        ".findOne({ id: req.",
        "WHERE id = ${req.",
        "get_user(params['id'])",
    )
    for rel, text in file_texts.items():
        for needle in needles:
            if needle in text:
                line_no = _line_of(text, needle)
                from backendsentinel.models import CodeLocation

                loc = CodeLocation(
                    path=rel,
                    line_start=line_no,
                    snippet=_snippet(text, line_no),
                )
                findings.append(
                    Finding(
                        id="",
                        title="Possible IDOR: resource fetched from user-controlled identifier",
                        category=FindingCategory.BROKEN_AUTH,
                        severity=Severity.HIGH,
                        confidence=Confidence.SUSPECTED,
                        description=(
                            "A database lookup appears to use a client-supplied identifier without "
                            "an obvious ownership or role check in the same snippet."
                        ),
                        impact="Attackers may access other tenants' or users' objects by guessing IDs.",
                        locations=[loc],
                        evidence=[f"Matched pattern: {needle}"],
                        remediation=Remediation(
                            summary="Scope queries by authenticated principal (user id, tenant id, role).",
                            patch_hint=(
                                "Add `AND org_id = ?` / `filter(user_id=current_user.id)` "
                                "before returning data."
                            ),
                        ),
                        cwe="CWE-639",
                        owasp_api="API1:2023 Broken Object Level Authorization",
                    )
                )
    return findings


def _line_of(text: str, needle: str) -> int:
    for i, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return i
    return 1


def _snippet(text: str, line: int) -> str:
    lines = text.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:240]
    return ""