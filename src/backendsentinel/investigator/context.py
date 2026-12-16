from __future__ import annotations

from pathlib import Path

from backendsentinel.models import Finding, ScanResult


def build_investigation_bundle(result: ScanResult, max_files: int = 12) -> str:
    arch = result.architecture
    parts: list[str] = [
        "# BackendSentinel architecture summary",
        f"Root: {arch.root}",
        f"Languages: {', '.join(arch.languages) or 'unknown'}",
        f"Frameworks: {', '.join(arch.frameworks) or 'unknown'}",
        "",
    ]
    repo_ctx = arch.metadata.get("repository_context")
    if repo_ctx:
        parts.append("## Repository context (threat model)")
        if repo_ctx.get("application_name"):
            parts.append(f"Application: {repo_ctx['application_name']}")
        if repo_ctx.get("summary"):
            parts.append(repo_ctx["summary"])
        if repo_ctx.get("notes"):
            for note in repo_ctx["notes"]:
                parts.append(f"- {note}")
        parts.append("")

    parts.append("## Routes (sample)")
    for route in arch.routes[:40]:
        auth = (
            "authenticated"
            if route.authenticated
            else "unauthenticated" if route.authenticated is False else "unknown"
        )
        parts.append(f"- {route.method} {route.path} [{auth}] @ {route.location.path}:{route.location.line_start}")

    parts.append("\n## Deterministic findings")
    for f in result.findings[:25]:
        parts.append(f"- [{f.severity}] {f.title} ({f.category})")
        for ev in f.evidence[:3]:
            parts.append(f"  - {ev}")

    parts.append("\n## Code excerpts")
    root = Path(arch.root)
    picked = _pick_files_for_review(root, result.findings, max_files=max_files)
    for rel in picked:
        path = root / rel
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        excerpt = "\n".join(text.splitlines()[:120])
        parts.append(f"\n### {rel}\n```\n{excerpt}\n```")

    return "\n".join(parts)


def _pick_files_for_review(root: Path, findings: list[Finding], max_files: int) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()
    for finding in findings:
        for loc in finding.locations:
            if loc.path in seen:
                continue
            seen.add(loc.path)
            ordered.append(loc.path)
            if len(ordered) >= max_files:
                return ordered
    return ordered