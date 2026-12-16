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

_WEBHOOK_ROUTE_RE = re.compile(r"""(?i)/webhook|/hooks/|stripe|github.*hook|slack.*event""")
_SIG_PATTERNS = (
    "stripe-signature",
    "x-hub-signature",
    "x-slack-signature",
    "verify_hmac",
    "timingSafeEqual",
    "constructEvent",
)


def analyze(arch: ApplicationArchitecture, file_texts: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    webhook_files = {
        rel: text for rel, text in file_texts.items() if _WEBHOOK_ROUTE_RE.search(text)
    }
    if not webhook_files:
        return []

    project_has_verification = any(
        any(sig.lower() in text.lower() for sig in _SIG_PATTERNS) for text in file_texts.values()
    )

    reported_files: set[str] = set()
    for rel, text in webhook_files.items():
        if project_has_verification:
            continue
        hook_line = next(
            (i for i, line in enumerate(text.splitlines(), start=1) if _WEBHOOK_ROUTE_RE.search(line)),
            None,
        )
        if hook_line is None or rel in reported_files:
            continue
        reported_files.add(rel)
        loc = CodeLocation(path=rel, line_start=hook_line, snippet=text.splitlines()[hook_line - 1].strip()[:240])
        findings.append(
                Finding(
                    id="",
                    title="Webhook endpoint without observable signature verification",
                    category=FindingCategory.WEBHOOK,
                    severity=Severity.HIGH,
                    confidence=Confidence.SUSPECTED,
                    description=(
                        "Inbound webhook routes were found, but no HMAC/signature verification "
                        "helpers appear anywhere in the scanned tree."
                    ),
                    impact="Attackers can forge payment, SCM, or integration events.",
                    locations=[loc],
                    evidence=["Webhook path discovered", "No signature verification symbol in repository"],
                    remediation=Remediation(
                        summary="Verify provider signatures with constant-time comparison and reject stale timestamps.",
                        patch_hint=(
                            "Use Stripe `constructEvent`, GitHub HMAC SHA256, "
                            "or Slack signing secret validation."
                        ),
                    ),
                    cwe="CWE-345",
                    owasp_api="API8:2023 Security Misconfiguration",
                )
        )
    return findings