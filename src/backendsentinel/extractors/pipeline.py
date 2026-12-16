from __future__ import annotations

from pathlib import Path

from backendsentinel.discovery.repo import iter_source_files
from backendsentinel.extractors.express import extract_express
from backendsentinel.extractors.fastapi import extract_fastapi
from backendsentinel.extractors.generic import extract_generic_data_access, extract_generic_routes
from backendsentinel.models import ApplicationArchitecture, MiddlewareRef


def enrich_architecture(arch: ApplicationArchitecture) -> ApplicationArchitecture:
    root = Path(arch.root)
    files = iter_source_files(root)
    routes = list(arch.routes)
    middleware: list[MiddlewareRef] = list(arch.middleware)
    data_access = list(arch.data_access)

    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(root))
        if path.suffix in {".js", ".ts", ".mjs", ".cjs"}:
            routes.extend(extract_express(rel, text))
        if path.suffix == ".py":
            routes.extend(extract_fastapi(rel, text))
        data_access.extend(extract_generic_data_access(rel, text))
        middleware.extend(_extract_middleware_names(rel, text))

    if not routes:
        for path in files:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = str(path.relative_to(root))
            routes.extend(extract_generic_routes(rel, text))

    arch.routes = _dedupe_routes(routes)
    arch.middleware = middleware
    arch.data_access = data_access
    return arch


def _dedupe_routes(routes):
    seen: set[tuple[str, str, str]] = set()
    out = []
    for r in routes:
        key = (r.method, r.path, r.location.path)
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out


def _extract_middleware_names(rel: str, text: str) -> list[MiddlewareRef]:
    from backendsentinel.models import CodeLocation

    refs: list[MiddlewareRef] = []
    keywords = {
        "authenticate": "auth",
        "authMiddleware": "auth",
        "requireAuth": "auth",
        "jwt": "auth",
        "verifyToken": "auth",
        "tenant": "tenant",
        "multiTenant": "tenant",
        "orgId": "tenant",
        "rateLimit": "rate-limit",
        "cors": "cors",
        "verifyWebhook": "webhook",
        "webhookSignature": "webhook",
    }
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        for kw, kind in keywords.items():
            if kw in line:
                refs.append(
                    MiddlewareRef(
                        name=kw,
                        kind=kind,
                        location=CodeLocation(path=rel, line_start=i, snippet=line.strip()[:200]),
                    )
                )
    return refs