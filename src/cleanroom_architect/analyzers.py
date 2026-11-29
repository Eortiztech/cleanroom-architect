"""Deterministic AST, C header, Swift boundary, and manifest analyzers.

Author: Eric Luis Ortiz (https://www.linkedin.com/in/eortiztech/)
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import ast
import os
import re
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from cleanroom_architect.models import (
    ASTAnalyzer,
    AuditPolicy,
    DeclaredDependency,
    LanguageKind,
    ModuleSummary,
    RepoAuditContext,
)

SKIP_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".build",
        "build",
        "dist",
        "node_modules",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)

_RE_SPDX: Final[re.Pattern[str]] = re.compile(
    r"SPDX-License-Identifier:\s*([A-Za-z0-9.-]+)"
)
_RE_C_COMMENTS: Final[re.Pattern[str]] = re.compile(
    r"/\*[\s\S]*?\*/|//[^\n]*"
)
_RE_C_INCLUDE: Final[re.Pattern[str]] = re.compile(
    r"^\s*#\s*(?:include|import)\s*[<\"]([^>\"]+)[>\"]",
    re.MULTILINE,
)
_RE_C_OBJC_IMPORT: Final[re.Pattern[str]] = re.compile(
    r"^\s*#\s*import\s+[<\"]([^>\"]+)[>\"]",
    re.MULTILINE,
)
_RE_C_ALLOC: Final[re.Pattern[str]] = re.compile(
    r"\b(malloc|calloc|realloc|free)\s*\("
)
_RE_C_DECL: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:typedef\s+(?:struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)|"
    r"[A-Za-z_][A-Za-z0-9_\s\*]+\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^;]*\)\s*(?:;|{))",
    re.MULTILINE,
)

_RE_SWIFT_IMPORT: Final[re.Pattern[str]] = re.compile(
    r"^\s*(?:@[A-Za-z0-9_]+\s+)*import\s+(?:struct\s+|class\s+|enum\s+|func\s+|protocol\s+)?([A-Za-z0-9_.]+)",
    re.MULTILINE,
)
_RE_SWIFT_DECL: Final[re.Pattern[str]] = re.compile(
    r"\b(?:public\s+|internal\s+|package\s+)?(?:final\s+)?(?:actor|struct|class|protocol|enum)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_RE_SWIFT_CONCURRENCY: Final[re.Pattern[str]] = re.compile(
    r"(@MainActor|@Sendable|\bSendable\b|\bactor\b|\bnonisolated\b)"
)
_RE_SWIFTPM_PKG: Final[re.Pattern[str]] = re.compile(
    r"\.package\s*\(\s*url\s*:\s*\"([^\"]+)\"([^)]*)\)"
)
_RE_PEP508_NAME: Final[re.Pattern[str]] = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(.*)$"
)

KNOWN_PERMISSIVE_PYPI_LICENSES: Final[dict[str, str]] = {
    "pydantic": "MIT",
    "pytest": "MIT",
    "mypy": "MIT",
    "click": "BSD-3-Clause",
    "rich": "MIT",
    "httpx": "BSD-3-Clause",
    "numpy": "BSD-3-Clause",
}


def normalize_dep_name(name: str) -> str:
    """PEP 503 canonical package name normalization."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def infer_layer(relative_path: str) -> str:
    """Infer architectural layer label from repository-relative path."""
    parts = Path(relative_path).parts
    if len(parts) >= 2 and parts[0] == "Sources":
        return parts[1]
    if len(parts) >= 2 and parts[0] == "src":
        return f"src/{parts[1]}"
    if parts and parts[0].lower() in {"tests", "test"}:
        return "tests"
    if parts and parts[0] == "tools":
        return "tools"
    return "root"


def _extract_spdx(content: str) -> str | None:
    match = _RE_SPDX.search(content[:1024])
    return match.group(1) if match else None


class PythonASTAnalyzer:
    """ASTAnalyzer for Python 3.12+ modules using stdlib `ast`."""

    def supports(self, path: Path) -> bool:
        return path.suffix.lower() == ".py"

    def analyze(self, path: Path, content: str, repo_root: Path) -> ModuleSummary:
        rel = str(path.relative_to(repo_root))
        imports: list[str] = []
        exports: list[str] = []
        traits: list[str] = []

        try:
            tree = ast.parse(content, filename=rel)
        except SyntaxError:
            return ModuleSummary(
                relative_path=rel,
                language=LanguageKind.PYTHON,
                layer=infer_layer(rel),
                line_count=len(content.splitlines()),
                spdx_identifier=_extract_spdx(content),
            )

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports.append(node.module)

        for stmt in tree.body:
            if isinstance(stmt, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
                if not stmt.name.startswith("_"):
                    exports.append(stmt.name)
                if isinstance(stmt, ast.ClassDef):
                    for base in stmt.bases:
                        if isinstance(base, ast.Name) and base.id == "Protocol":
                            traits.append("Protocol")
                if isinstance(stmt, ast.AsyncFunctionDef):
                    traits.append("async")

        return ModuleSummary(
            relative_path=rel,
            language=LanguageKind.PYTHON,
            layer=infer_layer(rel),
            line_count=len(content.splitlines()),
            imports=tuple(dict.fromkeys(imports)),
            exported_symbols=tuple(dict.fromkeys(exports)),
            concurrency_annotations=tuple(dict.fromkeys(traits)),
            spdx_identifier=_extract_spdx(content),
        )


class CHeaderSourceAnalyzer:
    """ASTAnalyzer for C17/C23 headers and implementation units."""

    def supports(self, path: Path) -> bool:
        return path.suffix.lower() in {".c", ".h"}

    def analyze(self, path: Path, content: str, repo_root: Path) -> ModuleSummary:
        rel = str(path.relative_to(repo_root))
        stripped = _RE_C_COMMENTS.sub("", content)

        includes = [m.group(1) for m in _RE_C_INCLUDE.finditer(stripped)]
        objc_imports = [f"objc-import:{m.group(1)}" for m in _RE_C_OBJC_IMPORT.finditer(stripped)]
        all_imports = [*includes, *objc_imports]

        allocs = [m.group(1) for m in _RE_C_ALLOC.finditer(stripped)]
        symbols: list[str] = []
        for match in _RE_C_DECL.finditer(stripped):
            sym = match.group(1) or match.group(2)
            if sym and sym not in {"if", "while", "for", "switch", "return", "sizeof"}:
                symbols.append(sym)

        concurrency: list[str] = []
        if "stdatomic.h" in includes or "_Atomic" in stripped:
            concurrency.append("C11_stdatomic")

        return ModuleSummary(
            relative_path=rel,
            language=LanguageKind.C,
            layer=infer_layer(rel),
            line_count=len(content.splitlines()),
            imports=tuple(dict.fromkeys(all_imports)),
            exported_symbols=tuple(dict.fromkeys(symbols[:24])),
            concurrency_annotations=tuple(concurrency),
            heap_alloc_calls=tuple(dict.fromkeys(allocs)),
            spdx_identifier=_extract_spdx(content),
        )


class SwiftSourceAnalyzer:
    """ASTAnalyzer for Swift 6.2 source files (excluding Package.swift)."""

    def supports(self, path: Path) -> bool:
        return path.suffix.lower() == ".swift" and path.name != "Package.swift"

    def analyze(self, path: Path, content: str, repo_root: Path) -> ModuleSummary:
        rel = str(path.relative_to(repo_root))
        stripped = _RE_C_COMMENTS.sub("", content)

        imports = [m.group(1) for m in _RE_SWIFT_IMPORT.finditer(stripped)]
        decls = [m.group(1) for m in _RE_SWIFT_DECL.finditer(stripped)]
        concurrency = [m.group(1) for m in _RE_SWIFT_CONCURRENCY.finditer(stripped)]

        return ModuleSummary(
            relative_path=rel,
            language=LanguageKind.SWIFT,
            layer=infer_layer(rel),
            line_count=len(content.splitlines()),
            imports=tuple(dict.fromkeys(imports)),
            exported_symbols=tuple(dict.fromkeys(decls)),
            concurrency_annotations=tuple(dict.fromkeys(concurrency)),
            spdx_identifier=_extract_spdx(content),
        )


def load_cleanroomignore(repo_root: Path) -> tuple[str, ...]:
    """Load custom local redaction terms/regexes from untracked .cleanroomignore."""
    ignore_path = repo_root / ".cleanroomignore"
    if not ignore_path.exists() or not ignore_path.is_file():
        return ()
    terms: list[str] = []
    for raw_line in ignore_path.read_text(encoding="utf-8", errors="replace").splitlines():
        entry = raw_line.strip()
        if entry and not entry.startswith("#"):
            terms.append(entry)
    return tuple(terms)


def detect_root_license_spdx(repo_root: Path) -> tuple[bool, str | None]:
    """Inspect root LICENSE file and classify canonical SPDX identifier."""
    for candidate in ("LICENSE", "LICENSE.md", "LICENSE.txt"):
        lic_path = repo_root / candidate
        if lic_path.exists() and lic_path.is_file():
            text = lic_path.read_text(encoding="utf-8", errors="replace")
            if "Permission is hereby granted, free of charge" in text or "MIT License" in text:
                return True, "MIT"
            if "Apache License" in text and "Version 2.0" in text:
                return True, "Apache-2.0"
            if "Redistribution and use in source and binary forms" in text:
                return True, "BSD-3-Clause"
            return True, "Custom"
    return False, None


def parse_manifests_and_policy(
    repo_root: Path,
    *,
    extra_allowed_deps: Sequence[str] = (),
) -> tuple[tuple[DeclaredDependency, ...], AuditPolicy]:
    """Parse pyproject.toml and Package.swift dependencies plus [tool.cleanroom_architect]."""
    deps: list[DeclaredDependency] = []
    required_spdx = "MIT"
    allowed: set[str] = {normalize_dep_name(d) for d in extra_allowed_deps}
    enforce_corec_apple = True
    enforce_corec_alloc = True
    enforce_swift_dir = True

    pyproject_path = repo_root / "pyproject.toml"
    if pyproject_path.exists() and pyproject_path.is_file():
        try:
            data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError:
            data = {}
        project_tbl = data.get("project", {})
        if isinstance(project_tbl, dict):
            raw_deps = project_tbl.get("dependencies", [])
            if isinstance(raw_deps, list):
                for item in raw_deps:
                    if isinstance(item, str):
                        m = _RE_PEP508_NAME.match(item)
                        if m:
                            pkg_name = m.group(1)
                            spec = m.group(2).strip() or "*"
                            norm = normalize_dep_name(pkg_name)
                            deps.append(
                                DeclaredDependency(
                                    name=pkg_name,
                                    version_spec=spec,
                                    ecosystem="pypi",
                                    source_manifest="pyproject.toml",
                                    spdx_license=KNOWN_PERMISSIVE_PYPI_LICENSES.get(
                                        norm, "Verify-Upstream-SPDX"
                                    ),
                                )
                            )

        tool_tbl = data.get("tool", {})
        if isinstance(tool_tbl, dict):
            cfg = tool_tbl.get("cleanroom_architect", {})
            if isinstance(cfg, dict):
                if isinstance(cfg.get("spdx_license"), str):
                    required_spdx = str(cfg["spdx_license"])
                raw_allowed = cfg.get("allowed_dependencies", [])
                if isinstance(raw_allowed, list):
                    for item in raw_allowed:
                        if isinstance(item, str):
                            allowed.add(normalize_dep_name(item))
                if isinstance(cfg.get("enforce_corec_zero_apple_imports"), bool):
                    enforce_corec_apple = bool(cfg["enforce_corec_zero_apple_imports"])
                if isinstance(cfg.get("enforce_corec_zero_heap_alloc"), bool):
                    enforce_corec_alloc = bool(cfg["enforce_corec_zero_heap_alloc"])
                if isinstance(cfg.get("enforce_swift_layer_direction"), bool):
                    enforce_swift_dir = bool(cfg["enforce_swift_layer_direction"])

    pkg_swift = repo_root / "Package.swift"
    if pkg_swift.exists() and pkg_swift.is_file():
        swift_text = pkg_swift.read_text(encoding="utf-8", errors="replace")
        for match in _RE_SWIFTPM_PKG.finditer(swift_text):
            url = match.group(1)
            rest = match.group(2).strip().lstrip(",").strip() or "unspecified"
            pkg_slug = url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
            deps.append(
                DeclaredDependency(
                    name=pkg_slug,
                    version_spec=rest,
                    ecosystem="swiftpm",
                    source_manifest="Package.swift",
                    spdx_license="Verify-Upstream-SPDX",
                )
            )

    policy = AuditPolicy(
        required_spdx=required_spdx,
        allowed_dependencies=frozenset(allowed),
        enforce_corec_zero_apple_imports=enforce_corec_apple,
        enforce_corec_zero_heap_alloc=enforce_corec_alloc,
        enforce_swift_layer_direction=enforce_swift_dir,
        custom_blocklist_terms=load_cleanroomignore(repo_root),
    )
    return tuple(deps), policy


def build_repo_context(
    repo_root: Path,
    *,
    analyzers: Sequence[ASTAnalyzer] | None = None,
    extra_allowed_deps: Sequence[str] = (),
    only_rel_paths: set[str] | None = None,
) -> RepoAuditContext:
    """Scan repository files into an immutable RepoAuditContext."""
    resolved_root = repo_root.expanduser().resolve()
    active_analyzers: tuple[ASTAnalyzer, ...] = (
        tuple(analyzers)
        if analyzers is not None
        else (PythonASTAnalyzer(), CHeaderSourceAnalyzer(), SwiftSourceAnalyzer())
    )

    deps, policy = parse_manifests_and_policy(
        resolved_root,
        extra_allowed_deps=extra_allowed_deps,
    )
    has_license, root_spdx = detect_root_license_spdx(resolved_root)

    modules: list[ModuleSummary] = []
    raw_files: dict[str, str] = {}

    for current_root, dirs, files in os.walk(resolved_root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        base_path = Path(current_root)
        for filename in sorted(files):
            if filename in {".DS_Store", ".cleanroomignore"}:
                continue
            path = base_path / filename
            rel_str = str(path.relative_to(resolved_root))
            if only_rel_paths is not None and rel_str not in only_rel_paths:
                continue

            try:
                raw_bytes = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw_bytes or len(raw_bytes) > 1_048_576:
                continue

            text = raw_bytes.decode("utf-8", errors="replace")
            raw_files[rel_str] = text

            for analyzer in active_analyzers:
                if analyzer.supports(path):
                    modules.append(analyzer.analyze(path, text, resolved_root))
                    break

    return RepoAuditContext(
        repo_root=resolved_root,
        repo_name=resolved_root.name,
        has_license_file=has_license,
        detected_root_spdx=root_spdx,
        modules=tuple(modules),
        dependencies=deps,
        raw_files=raw_files,
        policy=policy,
    )
