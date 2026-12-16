from pathlib import Path

from backendsentinel.context import is_public_route, load_repository_context
from backendsentinel.scanner import scan_path


def test_load_demo_context():
    demo = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-express"
    ctx = load_repository_context(demo)
    assert ctx is not None
    assert ctx.application_name == "Vulnerable Express Demo"
    assert is_public_route("/health", ctx)
    assert is_public_route("/webhooks/stripe", ctx)


def test_context_reduces_false_positives_on_public_routes():
    demo = Path(__file__).resolve().parents[1] / "examples" / "vulnerable-express"
    result = scan_path(demo)
    titles = [f.title for f in result.findings]
    assert not any("Sensitive route" in t and "/health" in t for t in titles)