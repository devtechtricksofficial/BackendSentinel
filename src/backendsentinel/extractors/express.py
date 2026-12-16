from __future__ import annotations

import re

from backendsentinel.models import ApiRoute, CodeLocation, RouteMethod

_ROUTE_RE = re.compile(
    r"""(?:app|router)\.(get|post|put|patch|delete|all)\s*\(\s*['"`]([^'"`]+)['"`]""",
    re.IGNORECASE,
)
_USE_RE = re.compile(r"""\.use\s*\(\s*([^)]+)\)""")


def extract_express(rel: str, text: str) -> list[ApiRoute]:
    routes: list[ApiRoute] = []
    lines = text.splitlines()
    global_mw = _collect_use_middleware(text)
    for i, line in enumerate(lines, start=1):
        m = _ROUTE_RE.search(line)
        if not m:
            continue
        method = RouteMethod(m.group(1).upper())
        path = m.group(2)
        mw = list(global_mw)
        if "auth" in line.lower() or "authenticate" in line.lower():
            mw.append("inline-auth")
        routes.append(
            ApiRoute(
                method=method,
                path=path,
                handler=None,
                middleware=mw,
                location=CodeLocation(path=rel, line_start=i, snippet=line.strip()[:240]),
                authenticated=_guess_authenticated(mw, line),
            )
        )
    return routes


def _collect_use_middleware(text: str) -> list[str]:
    mw: list[str] = []
    for m in _USE_RE.finditer(text):
        chunk = m.group(1).lower()
        if "auth" in chunk or "jwt" in chunk:
            mw.append("auth-middleware")
        if "tenant" in chunk:
            mw.append("tenant-middleware")
    return mw


def _guess_authenticated(middleware: list[str], line: str) -> bool | None:
    if any("auth" in m for m in middleware):
        return True
    lower = line.lower()
    if "public" in lower or "/health" in lower:
        return False
    return None