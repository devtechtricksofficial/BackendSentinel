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

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"""(?i)(api[_-]?key|secret|password|token)\s*=\s*['"][^'"]{8,}['"]"""), "assignment"),
    (re.compile(r"""(?i)aws_secret_access_key\s*=\s*['"][^'"]+['"]"""), "aws"),
    (re.compile(r"""-----BEGIN (?:RSA )?PRIVATE KEY-----"""), "private-key"),
    (re.compile(r"""(?i)mongodb(\+srv)?://[^:]+:[^@]+@"""), "connection-string"),
]


def analyze(arch: ApplicationArchitecture, file_texts: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    for rel, text in file_texts.items():
        if rel.endswith((".md", ".example", ".sample")):
            continue
        if "example" in rel.lower() or "test" in rel.lower():
            continue
        for i, line in enumerate(text.splitlines(), start=1):
            if _looks_like_placeholder(line):
                continue
            for pattern, label in _SECRET_PATTERNS:
                if pattern.search(line):
                    loc = CodeLocation(path=rel, line_start=i, snippet=_redact(line))
                    findings.append(
                        Finding(
                            id="",
                            title="Hard-coded secret or credential material",
                            category=FindingCategory.EXPOSED_SECRET,
                            severity=Severity.HIGH,
                            confidence=Confidence.LIKELY,
                            description=f"Source appears to embed credentials ({label}) directly in the repository.",
                            impact="Leaked secrets enable lateral movement, data breach, and forged webhooks.",
                            locations=[loc],
                            evidence=["Secret pattern matched in application source"],
                            remediation=Remediation(
                                summary="Move secrets to a vault or environment variables; rotate exposed values.",
                                patch_hint="Replace literal with `process.env.MY_SECRET` / `os.environ['MY_SECRET']`.",
                            ),
                            cwe="CWE-798",
                            owasp_api="API8:2023 Security Misconfiguration",
                        )
                    )
                    break
    return findings


def _looks_like_placeholder(line: str) -> bool:
    lower = line.lower()
    return any(x in lower for x in ("changeme", "example", "xxx", "your_", "placeholder", "redact"))


def _redact(line: str) -> str:
    return re.sub(r"(['\"])([^'\"]{4})([^'\"]*)(['\"])", r"\1\2***\4", line.strip()[:200])