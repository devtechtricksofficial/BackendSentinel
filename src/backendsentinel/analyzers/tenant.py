from __future__ import annotations

import re

from backendsentinel.models import (
    ApplicationArchitecture,
    CodeLocation,
    Confidence,
    Finding,
    FindingCategory,
    Remediation,
    Severity,
)

_TENANT_MARKERS = ("tenant_id", "org_id", "organization_id", "workspace_id", "account_id")
_QUERY_WITHOUT_TENANT_RE = re.compile(
    r"""(?:SELECT|UPDATE|DELETE|find\(|findOne\(|aggregate\().{0,120}""",
    re.IGNORECASE | re.DOTALL,
)


def analyze(arch: ApplicationArchitecture, file_texts: dict[str, str]) -> list[Finding]:
    if not any(m.kind == "tenant" for m in arch.middleware):
        return []

    findings: list[Finding] = []
    for rel, text in file_texts.items():
        if not _QUERY_WITHOUT_TENANT_RE.search(text):
            continue
        tenant_refs = sum(1 for m in _TENANT_MARKERS if m in text)
        if tenant_refs == 0:
            continue
        for i, line in enumerate(text.splitlines(), start=1):
            if not _QUERY_WITHOUT_TENANT_RE.search(line):
                continue
            if any(m in line for m in _TENANT_MARKERS):
                continue
            if not any(k in line.lower() for k in ("select", "update", "delete", "find", "where")):
                continue
            loc = CodeLocation(path=rel, line_start=i, snippet=line.strip()[:240])
            findings.append(
                Finding(
                    id="",
                    title="Tenant context present but query may omit tenant scoping",
                    category=FindingCategory.TENANT_ISOLATION,
                    severity=Severity.HIGH,
                    confidence=Confidence.SUSPECTED,
                    description=(
                        "The codebase references multi-tenant identifiers, but this data access "
                        "line does not include an obvious tenant filter."
                    ),
                    impact="Cross-tenant data leaks in SaaS deployments (broken tenant isolation).",
                    locations=[loc],
                    evidence=["Tenant middleware/marker detected elsewhere in file"],
                    remediation=Remediation(
                        summary="Enforce tenant_id in all queries via repository layer or row-level security.",
                        patch_hint=(
                            "Add mandatory `tenant_id` filter from authenticated session, "
                            "not from request body."
                        ),
                    ),
                    cwe="CWE-284",
                    owasp_api="API1:2023 Broken Object Level Authorization",
                )
            )
    return findings[:15]