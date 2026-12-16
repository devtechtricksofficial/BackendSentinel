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

_JWT_VERIFY_RE = re.compile(r"jwt\.verify\s*\([^)]+\)", re.IGNORECASE)
_ALG_NONE_RE = re.compile(r"algorithm\s*[:=]\s*['\"]none['\"]", re.IGNORECASE)
_DECODE_NO_VERIFY_RE = re.compile(
    r"jwt\.decode\s*\([^)]*,\s*options\s*=\s*\{[^}]*verify_signature\s*:\s*false",
    re.IGNORECASE,
)


def analyze(arch: ApplicationArchitecture, file_texts: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    for rel, text in file_texts.items():
        findings.extend(_scan_file(rel, text))
    return findings


def _scan_file(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        loc = CodeLocation(path=rel, line_start=i, snippet=line.strip()[:240])
        if _ALG_NONE_RE.search(line):
            findings.append(_jwt_finding(loc, "JWT accepts `none` algorithm", Severity.CRITICAL))
        compact = line.replace(" ", "")
        if _DECODE_NO_VERIFY_RE.search(line) or "verify_signature:false" in compact.lower():
            findings.append(
                _jwt_finding(loc, "JWT signature verification disabled", Severity.CRITICAL)
            )
        if _JWT_VERIFY_RE.search(line) and "algorithms" not in line and "audience" not in line:
            findings.append(
                _jwt_finding(
                    loc,
                    "JWT verify call without explicit algorithms/audience constraints",
                    Severity.MEDIUM,
                )
            )
    return findings


def _jwt_finding(loc: CodeLocation, title: str, severity: Severity) -> Finding:
    return Finding(
        id="",
        title=title,
        category=FindingCategory.JWT,
        severity=severity,
        confidence=Confidence.LIKELY if severity == Severity.CRITICAL else Confidence.SUSPECTED,
        description=(
            "Token validation should pin allowed algorithms, validate issuer/audience, "
            "and never disable signature verification."
        ),
        impact="Weak JWT handling enables token forgery and account takeover.",
        locations=[loc],
        evidence=[loc.snippet or ""],
        remediation=Remediation(
            summary="Use a maintained JWT library with explicit `algorithms`, `issuer`, and `audience` checks.",
            patch_hint='jwt.verify(token, key, algorithms=["RS256"], audience="...", issuer="...")',
        ),
        cwe="CWE-347",
        owasp_api="API2:2023 Broken Authentication",
    )