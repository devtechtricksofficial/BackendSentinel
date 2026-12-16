from __future__ import annotations

import json

from backendsentinel.models import ScanResult, Severity


def render_sarif(result: ScanResult) -> str:
    rules = {}
    results = []
    for finding in result.findings:
        rule_id = finding.category.value
        rules[rule_id] = {
            "id": rule_id,
            "name": finding.category.value,
            "shortDescription": {"text": finding.title[:120]},
            "defaultConfiguration": {"level": _sarif_level(finding.severity)},
        }
        for loc in finding.locations:
            results.append(
                {
                    "ruleId": rule_id,
                    "level": _sarif_level(finding.severity),
                    "message": {"text": finding.description},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": loc.path},
                                "region": {"startLine": loc.line_start},
                            }
                        }
                    ],
                }
            )

    doc = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "BackendSentinel",
                        "informationUri": "https://github.com/devtechtricksofficial/BackendSentinel",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2)


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"