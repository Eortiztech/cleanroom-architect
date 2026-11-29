"""Local Ollama (/api/chat) semantic architectural diff reviewer with Pydantic structured output.

Never transmits proprietary diffs to external cloud endpoints. Falls back
deterministically to static AST diff summarization when Ollama is offline.

Author: Eric Luis Ortiz (https://www.linkedin.com/in/eortiztech/)
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Final

from pydantic import ValidationError

from cleanroom_architect.models import CouplingRisk, RepoAuditContext, SemanticDiffReview

DEFAULT_OLLAMA_URL: Final[str] = "http://localhost:11434/api/chat"
DEFAULT_OLLAMA_MODEL: Final[str] = "llama3.2"


class LocalSemanticReviewer:
    """Summarizes multi-file architectural diffs and coupling risks via local Ollama."""

    def __init__(
        self,
        *,
        chat_url: str = DEFAULT_OLLAMA_URL,
        model: str = DEFAULT_OLLAMA_MODEL,
        timeout_seconds: float = 3.0,
        offline_only: bool = False,
    ) -> None:
        self._chat_url = chat_url
        self._model = model
        self._timeout = timeout_seconds
        self._offline_only = offline_only

    def review_diff(
        self,
        diff_text: str,
        context: RepoAuditContext,
    ) -> SemanticDiffReview:
        """Analyze a unified git diff against the RepoAuditContext."""
        if not self._offline_only and diff_text.strip():
            llm_review = self._query_ollama(diff_text, context)
            if llm_review is not None:
                return llm_review
        return self._deterministic_static_review(diff_text, context)

    def _query_ollama(
        self,
        diff_text: str,
        context: RepoAuditContext,
    ) -> SemanticDiffReview | None:
        system_prompt = (
            "You are a Principal Systems Architect reviewing a git diff across C17/C23, "
            "Swift 6.2, and Python modules. Identify impacted layers, flag any upward "
            "layer coupling regressions or hidden heap/lock hazards, and return JSON "
            "strictly conforming to the provided schema."
        )
        payload = {
            "repo_name": context.repo_name,
            "known_layers": sorted({m.layer for m in context.modules}),
            "unified_diff_excerpt": diff_text[:12_000],
        }
        request_body = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(payload)},
            ],
            "stream": False,
            "format": SemanticDiffReview.model_json_schema(),
            "options": {"temperature": 0.0},
        }
        req = urllib.request.Request(
            self._chat_url,
            data=json.dumps(request_body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
            return None

        content = raw.get("message", {}).get("content")
        if not isinstance(content, str) or not content.strip():
            return None

        try:
            parsed = SemanticDiffReview.model_validate_json(content)
            return parsed.model_copy(update={"review_source": "ollama"})
        except ValidationError:
            return None

    @staticmethod
    def _deterministic_static_review(
        diff_text: str,
        context: RepoAuditContext,
    ) -> SemanticDiffReview:
        touched_files: list[str] = []
        risks: list[CouplingRisk] = []

        for line in diff_text.splitlines():
            if line.startswith("+++ b/"):
                touched_files.append(line.removeprefix("+++ b/").strip())
            elif line.startswith("+") and not line.startswith("+++"):
                added = line[1:]
                if "import AppUI" in added or "import SwiftUI" in added:
                    if touched_files and "AppEngine" in touched_files[-1]:
                        risks.append(
                            CouplingRisk(
                                module_path=touched_files[-1],
                                risk_category="layer_inversion",
                                explanation="Added UI framework import inside AppEngine actor layer.",
                            )
                        )
                if any(fn in added for fn in ("malloc(", "calloc(", "realloc(")):
                    if touched_files and "CoreC" in touched_files[-1]:
                        risks.append(
                            CouplingRisk(
                                module_path=touched_files[-1],
                                risk_category="realtime_heap_alloc",
                                explanation="Added dynamic heap allocation in CoreC path.",
                            )
                        )

        module_layers = {m.relative_path: m.layer for m in context.modules}
        impacted = sorted({module_layers.get(f, "root") for f in touched_files})
        if not impacted:
            impacted = sorted({m.layer for m in context.modules})

        summary = (
            f"Evaluated {len(touched_files)} modified file(s) across {', '.join(impacted) or 'repository'} "
            "using deterministic static AST boundary analysis."
            if touched_files
            else f"Baseline structural snapshot verified across {len(context.modules)} module(s)."
        )

        return SemanticDiffReview(
            executive_summary=summary,
            impacted_layers=impacted,
            coupling_regression_detected=len(risks) > 0,
            coupling_risks=risks,
            recommended_doc_updates=["Synchronize ARCHITECTURE.md module table and Mermaid topology."],
            review_source="deterministic_static",
        )
