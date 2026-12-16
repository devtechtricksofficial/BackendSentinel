from pathlib import Path

from backendsentinel.report.html import render_html_report
from backendsentinel.scanner import scan_path
from backendsentinel.ui.server import _validate_scan_path


def test_html_report_contains_findings():
    demo = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-express"
    html = render_html_report(scan_path(demo))
    assert "<!DOCTYPE html>" in html
    assert "BackendSentinel" in html
    assert "jwt_implementation" in html or "JWT" in html


def test_validate_scan_path_allows_repo_subdir():
    root = Path(__file__).resolve().parents[1]
    demo = root / "examples" / "vulnerable-express"
    resolved = _validate_scan_path(demo, {root.resolve()})
    assert resolved.is_dir()