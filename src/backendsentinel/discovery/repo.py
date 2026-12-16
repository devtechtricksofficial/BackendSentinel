from __future__ import annotations

import json
from pathlib import Path

from backendsentinel.models import ApplicationArchitecture, DependencyRef

IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    "coverage",
    ".next",
    "target",
}

LANG_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
}


def iter_source_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in IGNORE_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in LANG_BY_EXT:
            files.append(path)
    return sorted(files)


def detect_languages(files: list[Path]) -> list[str]:
    langs = {LANG_BY_EXT[f.suffix.lower()] for f in files if f.suffix.lower() in LANG_BY_EXT}
    return sorted(langs)


def load_dependencies(root: Path) -> list[DependencyRef]:
    deps: list[DependencyRef] = []
    pkg_json = root / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8"))
            combined = {}
            combined.update(data.get("dependencies") or {})
            combined.update(data.get("devDependencies") or {})
            for name, version in combined.items():
                deps.append(DependencyRef(name=name, version=str(version), ecosystem="npm"))
        except (json.JSONDecodeError, OSError):
            pass

    req = root / "requirements.txt"
    if req.is_file():
        for line in req.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name = line.split("==")[0].split("[")[0].strip()
            version = line.split("==")[1].strip() if "==" in line else None
            deps.append(DependencyRef(name=name, version=version, ecosystem="pip"))

    pyproject = root / "pyproject.toml"
    if pyproject.is_file() and not deps:
        text = pyproject.read_text(encoding="utf-8", errors="replace")
        if "fastapi" in text.lower():
            deps.append(DependencyRef(name="fastapi", version=None, ecosystem="pip"))
    return deps


def detect_frameworks(root: Path, deps: list[DependencyRef], files: list[Path]) -> list[str]:
    frameworks: set[str] = set()
    dep_names = {d.name.lower() for d in deps}
    mapping = {
        "express": "express",
        "@nestjs/core": "nestjs",
        "fastify": "fastify",
        "koa": "koa",
        "fastapi": "fastapi",
        "flask": "flask",
        "django": "django",
        "starlette": "starlette",
        "gin-gonic/gin": "gin",
        "fiber": "fiber",
        "spring-boot": "spring",
    }
    for name in dep_names:
        for key, fw in mapping.items():
            if key in name:
                frameworks.add(fw)

    sample = "\n".join(
        f.read_text(encoding="utf-8", errors="replace")[:4000]
        for f in files[:80]
        if f.stat().st_size < 200_000
    )
    heuristics = [
        ("from fastapi", "fastapi"),
        ("FastAPI(", "fastapi"),
        ("from flask", "flask"),
        ("express()", "express"),
        ("require('express')", "express"),
        ("@app.route", "flask"),
        ("gin.Default", "gin"),
    ]
    for needle, fw in heuristics:
        if needle in sample:
            frameworks.add(fw)
    return sorted(frameworks)


def discover_repository(root: Path) -> ApplicationArchitecture:
    root = root.resolve()
    files = iter_source_files(root)
    deps = load_dependencies(root)
    return ApplicationArchitecture(
        root=str(root),
        languages=detect_languages(files),
        frameworks=detect_frameworks(root, deps, files),
        dependencies=deps,
        metadata={"source_file_count": len(files)},
    )