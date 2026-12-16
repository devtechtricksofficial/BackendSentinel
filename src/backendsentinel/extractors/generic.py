from __future__ import annotations

import re

from backendsentinel.models import ApiRoute, CodeLocation, DataAccess, RouteMethod

_HTTP_RE = re.compile(
    r"""@(?:app|router|bp)\.(?:route|get|post|put|patch|delete)\s*\([^)]*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
_FLASK_RE = re.compile(
    r"""@app\.route\s*\(\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)


def extract_generic_routes(rel: str, text: str) -> list[ApiRoute]:
    routes: list[ApiRoute] = []
    for i, line in enumerate(text.splitlines(), start=1):
        for pattern in (_HTTP_RE, _FLASK_RE):
            m = pattern.search(line)
            if m:
                routes.append(
                    ApiRoute(
                        method=RouteMethod.UNKNOWN,
                        path=m.group(1),
                        location=CodeLocation(path=rel, line_start=i, snippet=line.strip()[:200]),
                    )
                )
    return routes


_SQL_PATTERNS = [
    (re.compile(r"""(?:execute|query)\s*\(\s*f['"]"""), "sql", True),
    (re.compile(r"""(?:execute|query)\s*\(\s*['"][^'"]*\+\s*"""), "sql", True),
    (re.compile(r"""\.find\s*\(\s*\{[^}]*\$"""), "nosql", True),
    (re.compile(r"""db\.collection\.find\s*\(\s*req\."""), "nosql", True),
]


def extract_generic_data_access(rel: str, text: str) -> list[DataAccess]:
    accesses: list[DataAccess] = []
    lines = text.splitlines()
    for i, line in enumerate(lines, start=1):
        lower = line.lower()
        if not any(k in lower for k in ("query", "execute", "find(", "aggregate", "cursor")):
            continue
        for pattern, kind, raw in _SQL_PATTERNS:
            if pattern.search(line):
                accesses.append(
                    DataAccess(
                        kind=kind,
                        operation=None,
                        raw_query=raw,
                        parameterized=False,
                        location=CodeLocation(path=rel, line_start=i, snippet=line.strip()[:240]),
                    )
                )
                break
        if "?" in line and ("query" in lower or "execute" in lower):
            accesses.append(
                DataAccess(
                    kind="sql",
                    raw_query=False,
                    parameterized=True,
                    location=CodeLocation(path=rel, line_start=i, snippet=line.strip()[:240]),
                )
            )
    return accesses