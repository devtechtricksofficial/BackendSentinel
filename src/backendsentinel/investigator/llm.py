from __future__ import annotations

import json
import os

import httpx

from backendsentinel.investigator.context import build_investigation_bundle
from backendsentinel.models import ScanResult

SYSTEM_PROMPT = """You are BackendSentinel, an application security investigator for backend systems.
You understand authorization flows and business logic, not only pattern matching.

Given architecture notes and deterministic findings, produce:
1. Executive summary (3-5 sentences)
2. Top exploitation scenarios ranked by realism
3. Authorization flow gaps to validate manually
4. Concrete remediation priorities (no generic advice)
5. Optional patch sketches as bullet points (not full files unless critical)

Be precise. Call out false positives when evidence is weak. Reference route paths and file paths from the bundle."""


def run_ai_investigation(result: ScanResult, *, model: str | None = None) -> str:
    api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("BACKENDSENTINEL_OPENAI_API_KEY")
    if not api_key:
        return _offline_investigation(result)

    bundle = build_investigation_bundle(result)
    chosen_model = model or os.environ.get("BACKENDSENTINEL_MODEL", "gpt-4o-mini")

    try:
        from openai import OpenAI
    except ImportError:
        msg = _offline_investigation(result)
        return msg + "\n\n(Install `pip install backendsentinel[ai]` for live LLM investigation.)"

    client = OpenAI(api_key=api_key)
    completion = client.chat.completions.create(
        model=chosen_model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": (
                    "Investigate this backend repository using the bundle below.\n\n"
                    f"{bundle}"
                ),
            },
        ],
        temperature=0.2,
    )
    return completion.choices[0].message.content or ""


def _offline_investigation(result: ScanResult) -> str:
    """Structured narrative when no API key is configured."""
    arch = result.architecture
    critical = [f for f in result.findings if f.severity in ("critical", "high")]
    lines = [
        "## BackendSentinel investigation (offline mode)",
        "",
        f"Repository exposes **{len(arch.routes)}** route handlers across "
        f"**{', '.join(arch.frameworks) or 'unknown'}** stack(s). "
        f"Deterministic pass reported **{len(result.findings)}** issues "
        f"({len(critical)} high or critical).",
        "",
        "### Likely attack paths",
    ]
    for finding in critical[:8]:
        lines.append(f"- **{finding.title}**: {finding.impact}")

    unauth = [r for r in arch.routes if r.authenticated is False]
    if unauth:
        lines.append("\n### Routes explicitly marked unauthenticated")
        for r in unauth[:10]:
            lines.append(f"- {r.method} {r.path} (`{r.location.path}:{r.location.line_start}`)")

    lines.append(
        "\n### Next step\nSet `OPENAI_API_KEY` and re-run with `--investigate` for "
        "deeper business-logic review and merge-ready patch proposals."
    )
    return "\n".join(lines)


def export_bundle_json(result: ScanResult) -> str:
    bundle = build_investigation_bundle(result)
    payload = {"bundle": bundle, "finding_count": len(result.findings)}
    return json.dumps(payload, indent=2)


def probe_openai_connectivity() -> bool:
    """Optional health check used by CLI."""
    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        return False
    try:
        resp = httpx.get(
            "https://api.openai.com/v1/models",
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=10.0,
        )
        return resp.status_code == 200
    except httpx.HTTPError:
        return False