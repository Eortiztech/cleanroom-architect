"""CLI and Git pre-commit hook orchestration for cleanroom-architect.

Author: Eric Luis Ortiz (https://www.linkedin.com/in/eortiztech/)
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import argparse
import json
import stat
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from cleanroom_architect.analyzers import build_repo_context
from cleanroom_architect.models import (
    AuditReport,
    ComplianceRule,
    DocRenderer,
    Finding,
    SemanticDiffReview,
)
from cleanroom_architect.ollama_reviewer import (
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_URL,
    LocalSemanticReviewer,
)
from cleanroom_architect.renderers import (
    ArchitectureDocRenderer,
    ThirdPartyNoticesRenderer,
)
from cleanroom_architect.rules import default_compliance_rules


def _staged_relative_paths(repo_root: Path) -> set[str] | None:
    res = subprocess.run(
        ["git", "-C", str(repo_root), "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return None
    paths = {line.strip() for line in res.stdout.splitlines() if line.strip()}
    # Always include root manifests and LICENSE during staged audits if present
    for root_file in ("pyproject.toml", "Package.swift", "LICENSE"):
        if (repo_root / root_file).exists():
            paths.add(root_file)
    return paths


def _git_diff_text(repo_root: Path, base_ref: str | None) -> str:
    cmd = ["git", "-C", str(repo_root), "diff"]
    if base_ref:
        cmd.append(base_ref)
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return res.stdout if res.returncode == 0 else ""


def audit_repository(
    repo_root: Path,
    *,
    rules: Sequence[ComplianceRule] | None = None,
    extra_allowed_deps: Sequence[str] = (),
    staged_only: bool = False,
) -> AuditReport:
    """Run all ComplianceRules against `repo_root` and return an AuditReport."""
    t0 = time.perf_counter()
    resolved = repo_root.expanduser().resolve()
    only_paths = _staged_relative_paths(resolved) if staged_only else None

    ctx = build_repo_context(
        resolved,
        extra_allowed_deps=extra_allowed_deps,
        only_rel_paths=only_paths,
    )
    active_rules = tuple(rules) if rules is not None else default_compliance_rules()

    findings: list[Finding] = []
    for rule in active_rules:
        findings.extend(rule.evaluate(ctx))

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    total_lines = sum(len(content.splitlines()) for content in ctx.raw_files.values())
    return AuditReport(
        repo_name=ctx.repo_name,
        files_scanned=len(ctx.raw_files),
        lines_scanned=total_lines,
        elapsed_ms=round(elapsed_ms, 3),
        findings=tuple(findings),
    )


def synchronize_docs(
    repo_root: Path,
    *,
    renderers: Sequence[DocRenderer] | None = None,
    reviewer: LocalSemanticReviewer | None = None,
    diff_base: str | None = None,
    extra_allowed_deps: Sequence[str] = (),
) -> list[Path]:
    """Regenerate ARCHITECTURE.md and THIRD_PARTY_NOTICES.md from repository AST/manifests."""
    resolved = repo_root.expanduser().resolve()
    ctx = build_repo_context(resolved, extra_allowed_deps=extra_allowed_deps)
    active_renderers: tuple[DocRenderer, ...] = (
        tuple(renderers)
        if renderers is not None
        else (ArchitectureDocRenderer(), ThirdPartyNoticesRenderer())
    )

    semantic_review: SemanticDiffReview | None = None
    if reviewer is not None:
        diff_text = _git_diff_text(resolved, diff_base)
        semantic_review = reviewer.review_diff(diff_text, ctx)

    written: list[Path] = []
    for renderer in active_renderers:
        out_path = resolved / renderer.target_filename
        rendered = renderer.render(ctx, semantic_review=semantic_review)
        out_path.write_text(rendered, encoding="utf-8")
        written.append(out_path)
    return written


def install_pre_commit_hook(repo_root: Path) -> Path:
    """Install an executable Git pre-commit hook running `cleanroom-architect audit --staged`."""
    resolved = repo_root.expanduser().resolve()
    git_dir = resolved / ".git"
    if not git_dir.exists() or not git_dir.is_dir():
        raise FileNotFoundError(f"No .git directory found at {resolved}")

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / "pre-commit"

    python_exe = sys.executable
    hook_script = (
        "#!/usr/bin/env bash\n"
        "# Installed by cleanroom-architect — Author: Eric Luis Ortiz (https://www.linkedin.com/in/eortiztech/)\n"
        "set -euo pipefail\n"
        'REPO_ROOT="$(git rev-parse --show-toplevel)"\n'
        f'PYTHONPATH="{Path(__file__).resolve().parents[1]}" "{python_exe}" -m cleanroom_architect.cli audit "$REPO_ROOT" --staged\n'
    )
    hook_path.write_text(hook_script, encoding="utf-8")
    current_mode = hook_path.stat().st_mode
    hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path


def run_scan_benchmark(repo_root: Path, iterations: int = 50) -> dict[str, float | int]:
    """Benchmark AST analysis + full ComplianceRule evaluation speed."""
    resolved = repo_root.expanduser().resolve()
    total_files = 0
    total_lines = 0
    t0 = time.perf_counter()
    for _ in range(iterations):
        rep = audit_repository(resolved)
        total_files += rep.files_scanned
        total_lines += rep.lines_scanned
    elapsed = max(time.perf_counter() - t0, 1e-9)
    return {
        "iterations": iterations,
        "elapsed_seconds": round(elapsed, 4),
        "files_scanned_total": total_files,
        "lines_scanned_total": total_lines,
        "files_per_sec": round(total_files / elapsed, 1),
        "lines_per_sec": round(total_lines / elapsed, 1),
        "avg_repo_scan_ms": round((elapsed * 1000.0) / iterations, 3),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cleanroom-architect",
        description="Local-first static & semantic code auditor, PII scrubber, and ARCHITECTURE.md generator.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    aud = sub.add_parser("audit", help="Run architectural, dependency, SPDX, and PII/secret audit.")
    aud.add_argument("path", nargs="?", type=Path, default=Path("."))
    aud.add_argument("--allow-dep", action="append", default=[], help="Additional allowed dependency.")
    aud.add_argument("--staged", action="store_true", help="Audit only staged git files.")
    aud.add_argument("--json", action="store_true", help="Emit JSON report.")

    sync = sub.add_parser("sync-docs", help="Synchronize ARCHITECTURE.md and THIRD_PARTY_NOTICES.md.")
    sync.add_argument("path", nargs="?", type=Path, default=Path("."))
    sync.add_argument("--allow-dep", action="append", default=[])
    sync.add_argument("--diff-base", default=None, help="Optional git ref for semantic diff section.")
    sync.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL)
    sync.add_argument("--model", default=DEFAULT_OLLAMA_MODEL)
    sync.add_argument("--offline", action="store_true", help="Use deterministic static diff review.")

    rev = sub.add_parser("review-diff", help="Run semantic architectural diff review via local Ollama.")
    rev.add_argument("path", nargs="?", type=Path, default=Path("."))
    rev.add_argument("--base", default="HEAD")
    rev.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL)
    rev.add_argument("--model", default=DEFAULT_OLLAMA_MODEL)
    rev.add_argument("--offline", action="store_true")

    hook = sub.add_parser("install-hook", help="Install cleanroom-architect as a Git pre-commit hook.")
    hook.add_argument("path", nargs="?", type=Path, default=Path("."))

    bench = sub.add_parser("benchmark", help="Benchmark static AST & compliance scan throughput.")
    bench.add_argument("path", nargs="?", type=Path, default=Path("."))
    bench.add_argument("--iterations", type=int, default=50)

    args = parser.parse_args(argv)

    if args.command == "audit":
        report = audit_repository(
            args.path,
            extra_allowed_deps=args.allow_dep,
            staged_only=bool(args.staged),
        )
        if args.json:
            print(report.model_dump_json(indent=2))
        else:
            status = "PASSED" if report.passed else "FAILED"
            print(
                f"[cleanroom-architect] {status} — {report.files_scanned} files "
                f"({report.lines_scanned} lines) in {report.elapsed_ms:.2f} ms"
            )
            for f in report.findings:
                print(
                    f"  [{f.severity.value}] {f.rule_id} {f.relative_path}:{f.line_number} — {f.message}",
                    file=sys.stderr,
                )
        return 0 if report.passed else 1

    if args.command == "sync-docs":
        reviewer = LocalSemanticReviewer(
            chat_url=args.ollama_url,
            model=args.model,
            offline_only=bool(args.offline),
        )
        written = synchronize_docs(
            args.path,
            reviewer=reviewer,
            diff_base=args.diff_base,
            extra_allowed_deps=args.allow_dep,
        )
        for p in written:
            print(f"[cleanroom-architect] synchronized {p}")
        return 0

    if args.command == "review-diff":
        resolved = args.path.expanduser().resolve()
        ctx = build_repo_context(resolved)
        diff_txt = _git_diff_text(resolved, args.base)
        reviewer = LocalSemanticReviewer(
            chat_url=args.ollama_url,
            model=args.model,
            offline_only=bool(args.offline),
        )
        review = reviewer.review_diff(diff_txt, ctx)
        print(review.model_dump_json(indent=2))
        return 1 if review.coupling_regression_detected else 0

    if args.command == "install-hook":
        installed = install_pre_commit_hook(args.path)
        print(f"[cleanroom-architect] installed pre-commit hook at {installed}")
        return 0

    metrics = run_scan_benchmark(args.path, iterations=args.iterations)
    print(json.dumps(metrics, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
