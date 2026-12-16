from __future__ import annotations

import re

from backendsentinel.models import ApiRoute, CodeLocation, RouteMethod

_DECORATOR_RE = re.compile(
    r"""@(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
_DEPENDS_RE = re.compile(r"""Depends\s*\(\s*(\w+)""")


def extract_fastapi(rel: str, text: str) -> list[ApiRoute]:
    routes: list[ApiRoute] = []
    lines = text.splitlines()
    pending: tuple[RouteMethod, str, int, str] | None = None

    for i, line in enumerate(lines, start=1):
        m = _DECORATOR_RE.search(line)
        if m:
            pending = (RouteMethod(m.group(1).upper()), m.group(2), i, line.strip())
            continue
        if pending and line.strip().startswith("async def"):
            method, path, start, snippet = pending
            block = "\n".join(lines[start - 1 : min(i + 8, len(lines))])
            deps = _DEPENDS_RE.findall(block)
            mw = deps
            routes.append(
                ApiRoute(
                    method=method,
                    path=path,
                    handler=line.strip().split("(")[0].replace("async def ", ""),
                    middleware=mw,
                    location=CodeLocation(path=rel, line_start=start, snippet=snippet[:240]),
                    authenticated=_auth_from_deps(deps),
                )
            )
            pending = None
    return routes


def _auth_from_deps(deps: list[str]) -> bool | None:
    for d in deps:
        lower = d.lower()
        if any(x in lower for x in ("auth", "user", "current", "jwt", "token")):
            return True
    return None