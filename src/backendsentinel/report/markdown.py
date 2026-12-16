from __future__ import annotations

from backendsentinel.models import ScanResult


def render_markdown_report(result: ScanResult) -> str:
    arch = result.architecture
    lines = [
        "# BackendSentinel report",
        "",
        "## Architecture",
        f"- **Root:** `{arch.root}`",
        f"- **Languages:** {', '.join(arch.languages) or '—'}",
        f"- **Frameworks:** {', '.join(arch.frameworks) or '—'}",
        f"- **Routes indexed:** {len(arch.routes)}",
        f"- **Data access sites:** {len(arch.data_access)}",
        "",
        "## Findings",
    ]
    if not result.findings:
        lines.append("_No issues detected by deterministic analyzers._")
    for f in result.findings:
        lines.extend(
            [
                "",
                f"### {f.id} — {f.title}",
                f"- **Severity:** {f.severity} | **Confidence:** {f.confidence}",
                f"- **Category:** {f.category}",
                f"- **CWE:** {f.cwe or '—'} | **OWASP API:** {f.owasp_api or '—'}",
                "",
                f.description,
                "",
                f"**Impact:** {f.impact}",
            ]
        )
        for loc in f.locations:
            lines.append(f"- `{loc.path}:{loc.line_start}`")
        if f.remediation:
            lines.append(f"\n**Remediation:** {f.remediation.summary}")
            if f.remediation.patch_hint:
                lines.append(f"\n_Patch hint:_ {f.remediation.patch_hint}")
    if result.ai_investigation:
        lines.extend(["", "## AI investigation", "", result.ai_investigation])
    return "\n".join(lines)