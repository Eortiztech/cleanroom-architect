"""Deterministic DocRenderer implementations for ARCHITECTURE.md and THIRD_PARTY_NOTICES.md.

Author: Eric Luis Ortiz (https://www.linkedin.com/in/eortiztech/)
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

from cleanroom_architect.models import (
    ModuleSummary,
    RepoAuditContext,
    SemanticDiffReview,
)


def _node_id(label: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", label)
    return f"N_{cleaned}"


def _stem_map(modules: tuple[ModuleSummary, ...]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for mod in modules:
        posix = PurePosixPath(mod.relative_path)
        stem = posix.stem
        if stem != "__init__":
            mapping[stem] = mod.relative_path
        # Also index dotted Python module tail (e.g., cleanroom_architect.models)
        if mod.relative_path.startswith("src/") and mod.relative_path.endswith(".py"):
            dotted = mod.relative_path.removeprefix("src/").removesuffix(".py").replace("/", ".")
            mapping[dotted] = mod.relative_path
        # Index Swift/C layer names
        mapping[mod.layer] = mod.layer
    return mapping


class ArchitectureDocRenderer:
    """DocRenderer synchronizing ARCHITECTURE.md with actual AST & dependency boundaries."""

    @property
    def target_filename(self) -> str:
        return "ARCHITECTURE.md"

    def render(
        self,
        context: RepoAuditContext,
        semantic_review: SemanticDiffReview | None = None,
    ) -> str:
        total_loc = sum(m.line_count for m in context.modules)
        layers = sorted({m.layer for m in context.modules})

        lines: list[str] = [
            f"# Architecture — `{context.repo_name}`",
            "",
            "**Generated & Verified by:** `cleanroom-architect`  ",
            "**Author:** Eric Luis Ortiz ([LinkedIn](https://www.linkedin.com/in/eortiztech/))  ",
            f"**SPDX License:** `{context.detected_root_spdx or 'Unspecified'}`",
            "",
            "---",
            "",
            "## 1. Structural Summary",
            "",
            f"- **Analyzed Source Units:** `{len(context.modules)}` (`{total_loc}` lines of code)",
            f"- **Detected Architectural Layers:** {', '.join(f'`{lyr}`' for lyr in layers) if layers else '`none`'}",
            f"- **Declared Runtime Dependencies:** `{len(context.dependencies)}`",
            "",
            "---",
            "",
            "## 2. Dependency & Layer Topology",
            "",
            "```mermaid",
            "flowchart TD",
        ]

        edges = self._derive_internal_edges(context.modules)
        if edges:
            for src_label, dst_label in edges:
                lines.append(
                    f'    {_node_id(src_label)}["{src_label}"] --> {_node_id(dst_label)}["{dst_label}"]'
                )
        else:
            for lyr in layers or [context.repo_name]:
                lines.append(f'    {_node_id(lyr)}["{lyr}"]')

        lines.extend(
            [
                "```",
                "",
                "---",
                "",
                "## 3. Module Inventory",
                "",
                "| Module Path | Language | Layer | LOC | Key Exports | Concurrency / Traits |",
                "| :--- | :---: | :---: | ---: | :--- | :--- |",
            ]
        )

        for mod in context.modules:
            exports = ", ".join(f"`{s}`" for s in mod.exported_symbols[:5]) or "—"
            traits = ", ".join(f"`{t}`" for t in mod.concurrency_annotations) or "—"
            lines.append(
                f"| `{mod.relative_path}` | `{mod.language.value}` | `{mod.layer}` | "
                f"{mod.line_count} | {exports} | {traits} |"
            )

        lines.extend(
            [
                "",
                "---",
                "",
                "## 4. Enforced Architectural Guardrails",
                "",
                f"- **CoreC Zero Apple/ObjC Imports (`ARCH-001`):** `{context.policy.enforce_corec_zero_apple_imports}`",
                f"- **CoreC Zero Dynamic Heap Allocation (`ARCH-001`):** `{context.policy.enforce_corec_zero_heap_alloc}`",
                f"- **Swift Unidirectional Layering (`ARCH-001`):** `{context.policy.enforce_swift_layer_direction}`",
                f"- **Approved Third-Party Dependencies (`ARCH-002`):** "
                + (
                    ", ".join(f"`{d}`" for d in sorted(context.policy.allowed_dependencies))
                    if context.policy.allowed_dependencies
                    else "`zero-third-party`"
                ),
            ]
        )

        if semantic_review is not None:
            lines.extend(
                [
                    "",
                    "---",
                    "",
                    f"## 5. Semantic Diff Review (`{semantic_review.review_source}`)",
                    "",
                    f"**Summary:** {semantic_review.executive_summary}",
                    "",
                    f"- **Coupling Regression Detected:** `{semantic_review.coupling_regression_detected}`",
                    "- **Impacted Layers:** "
                    + (
                        ", ".join(f"`{lyr}`" for lyr in semantic_review.impacted_layers)
                        if semantic_review.impacted_layers
                        else "`none`"
                    ),
                ]
            )
            if semantic_review.coupling_risks:
                lines.append("")
                lines.append("### Flagged Coupling Risks")
                for risk in semantic_review.coupling_risks:
                    lines.append(
                        f"- **`{risk.module_path}` ({risk.risk_category}):** {risk.explanation}"
                    )

        lines.append("")
        return "\n".join(lines)

    @staticmethod
    def _derive_internal_edges(modules: tuple[ModuleSummary, ...]) -> list[tuple[str, str]]:
        index = _stem_map(modules)
        seen: set[tuple[str, str]] = set()
        for mod in modules:
            src_name = PurePosixPath(mod.relative_path).name
            for imp in mod.imports:
                clean_imp = imp.rsplit("/", 1)[-1].removesuffix(".h")
                target_path = index.get(imp) or index.get(clean_imp)
                if target_path and target_path != mod.relative_path:
                    dst_name = PurePosixPath(target_path).name
                    if src_name != dst_name:
                        seen.add((src_name, dst_name))
        return sorted(seen)[:32]


class ThirdPartyNoticesRenderer:
    """DocRenderer synchronizing THIRD_PARTY_NOTICES.md with manifest dependencies."""

    @property
    def target_filename(self) -> str:
        return "THIRD_PARTY_NOTICES.md"

    def render(
        self,
        context: RepoAuditContext,
        semantic_review: SemanticDiffReview | None = None,
    ) -> str:
        _ = semantic_review
        lines: list[str] = [
            f"# Third-Party Notices & SPDX Audit — `{context.repo_name}`",
            "",
            "**Generated & Verified by:** `cleanroom-architect`  ",
            "**Author:** Eric Luis Ortiz ([LinkedIn](https://www.linkedin.com/in/eortiztech/))  ",
            f"**Repository SPDX License:** `{context.detected_root_spdx or 'Unspecified'}`",
            "",
            "---",
            "",
            "## Runtime Dependency Ledger",
            "",
        ]

        if not context.dependencies:
            lines.append(
                "This repository declares **zero third-party runtime dependencies** "
                "across `pyproject.toml` and `Package.swift`."
            )
        else:
            lines.extend(
                [
                    "| Package | Version Spec | Ecosystem | Manifest | SPDX License |",
                    "| :--- | :---: | :---: | :---: | :--- |",
                ]
            )
            for dep in context.dependencies:
                lines.append(
                    f"| `{dep.name}` | `{dep.version_spec}` | `{dep.ecosystem}` | "
                    f"`{dep.source_manifest}` | `{dep.spdx_license}` |"
                )

        lines.append("")
        return "\n".join(lines)
