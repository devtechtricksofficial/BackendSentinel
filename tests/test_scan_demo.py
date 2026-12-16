from pathlib import Path

from backendsentinel.scanner import scan_path


def test_scan_finds_issues_in_demo_app():
    demo = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-express"
    result = scan_path(demo)
    assert len(result.architecture.routes) >= 3
    categories = {f.category for f in result.findings}
    assert "exposed_secret" in {c.value for c in categories}
    assert any(f.severity in ("critical", "high") for f in result.findings)


def test_markdown_report_has_findings():
    from backendsentinel.report.markdown import render_markdown_report

    demo = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-express"
    result = scan_path(demo)
    md = render_markdown_report(result)
    assert "BackendSentinel report" in md
    assert "Findings" in md