from __future__ import annotations

from pathlib import Path

from backendsentinel.analyzers import (
    auth_flow,
    injection,
    jwt_analyzer,
    secrets,
    tenant,
    webhooks,
)
from backendsentinel.discovery.repo import iter_source_files
from backendsentinel.models import ApplicationArchitecture, Finding

_ANALYZERS = [
    auth_flow.analyze,
    injection.analyze,
    jwt_analyzer.analyze,
    secrets.analyze,
    tenant.analyze,
    webhooks.analyze,
]


def run_analyzers(arch: ApplicationArchitecture) -> list[Finding]:
    root = Path(arch.root)
    files = iter_source_files(root)
    file_texts: dict[str, str] = {}
    for path in files:
        rel = str(path.relative_to(root))
        try:
            file_texts[rel] = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

    findings: list[Finding] = []
    counter = 1
    for analyzer in _ANALYZERS:
        for finding in analyzer(arch, file_texts):
            finding.id = f"BS-{counter:04d}"
            counter += 1
            findings.append(finding)

    findings.sort(key=lambda f: (_severity_rank(f.severity), f.title))
    return findings


def _severity_rank(severity) -> int:
    from backendsentinel.models import Severity

    order = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    return order.get(severity, 5)