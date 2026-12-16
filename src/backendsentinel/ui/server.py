from __future__ import annotations

import json
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from backendsentinel.report.html import render_html_report
from backendsentinel.scanner import scan_path

_DASHBOARD_HTML = (Path(__file__).parent / "dashboard.html").read_text(encoding="utf-8")


def run_dashboard(
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    default_path: Path | None = None,
    open_browser: bool = True,
) -> None:
    root_default = default_path or (Path.cwd() / "examples" / "vulnerable-express")
    allowed_roots = {Path.cwd().resolve(), Path(__file__).resolve().parents[3]}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            return

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                self._send_html(_DASHBOARD_HTML)
                return
            if parsed.path == "/api/health":
                self._send_json({"ok": True})
                return
            self.send_error(HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path != "/api/scan":
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8") if length else "{}"
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                self.send_error(HTTPStatus.BAD_REQUEST, "Invalid JSON")
                return
            target = Path(str(data.get("path", root_default))).expanduser()
            try:
                resolved = _validate_scan_path(target, allowed_roots)
            except ValueError as exc:
                self._send_json({"error": str(exc)}, status=400)
                return
            investigate = bool(data.get("investigate", False))
            try:
                result = scan_path(resolved, investigate=investigate)
            except FileNotFoundError as exc:
                self._send_json({"error": str(exc)}, status=404)
                return
            self._send_json(
                {
                    "html": render_html_report(result),
                    "summary": {
                        "findings": len(result.findings),
                        "routes": len(result.architecture.routes),
                        "frameworks": result.architecture.frameworks,
                    },
                }
            )

        def _send_html(self, content: str) -> None:
            encoded = content.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def _send_json(self, payload: dict, *, status: int = 200) -> None:
            encoded = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    server = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{port}/"
    print(f"BackendSentinel UI at {url}")
    print(f"Default scan path: {root_default.resolve()}")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.shutdown()


def _validate_scan_path(target: Path, allowed_roots: set[Path]) -> Path:
    resolved = target.resolve()
    if not resolved.is_dir():
        raise ValueError(f"Path is not a directory: {resolved}")
    for root in allowed_roots:
        try:
            resolved.relative_to(root)
            return resolved
        except ValueError:
            continue
    raise ValueError(
        "For safety, scans are limited to subdirectories of the current working directory."
    )