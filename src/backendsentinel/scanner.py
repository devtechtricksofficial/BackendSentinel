from __future__ import annotations

from pathlib import Path

from backendsentinel.analyzers import run_analyzers
from backendsentinel.context import load_repository_context
from backendsentinel.discovery import discover_repository
from backendsentinel.extractors import enrich_architecture
from backendsentinel.investigator import run_ai_investigation
from backendsentinel.models import ScanResult


def scan_path(
    target: str | Path,
    *,
    investigate: bool = False,
    ai_model: str | None = None,
) -> ScanResult:
    root = Path(target).expanduser().resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Scan target is not a directory: {root}")

    arch = discover_repository(root)
    arch = enrich_architecture(arch)
    repo_ctx = load_repository_context(root)
    if repo_ctx is not None:
        arch.metadata["repository_context"] = repo_ctx.model_dump()
    findings = run_analyzers(arch)
    result = ScanResult(architecture=arch, findings=findings, scan_mode="deterministic")

    if investigate:
        result.scan_mode = "deterministic+ai"
        result.ai_investigation = run_ai_investigation(result, model=ai_model)

    return result