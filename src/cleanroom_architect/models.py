"""Core Pydantic schemas and strict typing.Protocol interfaces for cleanroom-architect.

Defines `ASTAnalyzer`, `ComplianceRule`, and `DocRenderer` structural contracts.

Author: Eric Luis Ortiz (https://www.linkedin.com/in/eortiztech/)
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field


class LanguageKind(StrEnum):
    """Supported repository source and manifest languages."""

    PYTHON = "python"
    C = "c"
    SWIFT = "swift"
    MANIFEST = "manifest"


class Severity(StrEnum):
    """Rule finding severity levels."""

    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"


class ModuleSummary(BaseModel):
    """Deterministic structural AST/scanner summary for a single source file."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    relative_path: str
    language: LanguageKind
    layer: str
    line_count: int = Field(ge=0)
    imports: tuple[str, ...] = ()
    exported_symbols: tuple[str, ...] = ()
    concurrency_annotations: tuple[str, ...] = ()
    heap_alloc_calls: tuple[str, ...] = ()
    spdx_identifier: str | None = None


class DeclaredDependency(BaseModel):
    """Third-party dependency parsed from pyproject.toml or Package.swift."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    version_spec: str
    ecosystem: str
    source_manifest: str
    spdx_license: str = "MIT / BSD / Apache-2.0 (Declared)"


class Finding(BaseModel):
    """Compliance or security violation emitted by a ComplianceRule."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str
    severity: Severity
    relative_path: str
    line_number: int = Field(ge=0)
    message: str
    remediation: str


class CouplingRisk(BaseModel):
    """Individual architectural risk flagged during semantic diff analysis."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    module_path: str
    risk_category: str
    explanation: str


class SemanticDiffReview(BaseModel):
    """Pydantic structured output schema enforced on local Ollama diff reviews."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    executive_summary: str = Field(min_length=8)
    impacted_layers: list[str]
    coupling_regression_detected: bool
    coupling_risks: list[CouplingRisk]
    recommended_doc_updates: list[str]
    review_source: str = "ollama"


class AuditPolicy(BaseModel):
    """Repository-level policy loaded from pyproject.toml and CLI overrides."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    required_spdx: str = "MIT"
    allowed_dependencies: frozenset[str] = frozenset()
    enforce_corec_zero_apple_imports: bool = True
    enforce_corec_zero_heap_alloc: bool = True
    enforce_swift_layer_direction: bool = True
    custom_blocklist_terms: tuple[str, ...] = ()


class RepoAuditContext(BaseModel):
    """Aggregated immutable snapshot passed to ComplianceRule and DocRenderer instances."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repo_root: Path
    repo_name: str
    has_license_file: bool
    detected_root_spdx: str | None
    modules: tuple[ModuleSummary, ...]
    dependencies: tuple[DeclaredDependency, ...]
    raw_files: dict[str, str]
    policy: AuditPolicy


class AuditReport(BaseModel):
    """Final verification report emitted by cleanroom-architect."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repo_name: str
    files_scanned: int = Field(ge=0)
    lines_scanned: int = Field(ge=0)
    elapsed_ms: float = Field(ge=0.0)
    findings: tuple[Finding, ...]

    @property
    def passed(self) -> bool:
        return not any(f.severity == Severity.ERROR for f in self.findings)


@runtime_checkable
class ASTAnalyzer(Protocol):
    """Protocol for language-specific structural AST / header / manifest analyzers."""

    def supports(self, path: Path) -> bool:
        """Return True if this analyzer handles `path`."""
        ...

    def analyze(self, path: Path, content: str, repo_root: Path) -> ModuleSummary:
        """Extract deterministic structural metadata without executing untrusted code."""
        ...


@runtime_checkable
class ComplianceRule(Protocol):
    """Protocol for static architectural, dependency, SPDX, and PII/secret rules."""

    @property
    def rule_id(self) -> str:
        """Stable rule identifier (e.g., 'SEC-001', 'ARCH-002')."""
        ...

    def evaluate(self, context: RepoAuditContext) -> Sequence[Finding]:
        """Evaluate repository context and return zero or more Findings."""
        ...


@runtime_checkable
class DocRenderer(Protocol):
    """Protocol for deterministic repository documentation generators."""

    @property
    def target_filename(self) -> str:
        """Target filename relative to repository root (e.g., 'ARCHITECTURE.md')."""
        ...

    def render(
        self,
        context: RepoAuditContext,
        semantic_review: SemanticDiffReview | None = None,
    ) -> str:
        """Render synchronized Markdown documentation from analyzed repository context."""
        ...
