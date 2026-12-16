from __future__ import annotations

from backendsentinel.models import (
    ApplicationArchitecture,
    Confidence,
    Finding,
    FindingCategory,
    Remediation,
    Severity,
)


def analyze(arch: ApplicationArchitecture, file_texts: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    for access in arch.data_access:
        if access.raw_query and access.parameterized is False:
            cat = (
                FindingCategory.NOSQL_INJECTION
                if access.kind == "nosql"
                else FindingCategory.SQL_INJECTION
            )
            cwe = "CWE-943" if access.kind == "nosql" else "CWE-89"
            findings.append(
                Finding(
                    id="",
                    title=f"Potential {access.kind.upper()} injection via dynamic query construction",
                    category=cat,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.LIKELY,
                    description=(
                        "Query text or filter documents appear to be built with string "
                        "interpolation or concatenation instead of parameterized APIs."
                    ),
                    impact="Attackers may exfiltrate, modify, or destroy data depending on database privileges.",
                    locations=[access.location],
                    evidence=["Dynamic query pattern in data access layer"],
                    remediation=Remediation(
                        summary="Use bound parameters, ORM query builders, or driver-specific placeholder APIs.",
                        patch_hint="Replace f-strings / '+' SQL assembly with `?` placeholders or ORM filters.",
                    ),
                    cwe=cwe,
                    owasp_api="API8:2023 Security Misconfiguration",
                )
            )
    return findings