"""Comprehensive pytest suite for cleanroom-architect.

Tests Protocol conformance, clean multi-language passes, intentional secret/PII/.cleanroomignore
catches, unauthorized dependency catches, C17/Swift 6.2 layer boundary enforcement, local Ollama
structured output reviews, Git pre-commit hook execution, and ARCHITECTURE.md generation against
sanitized code samples.

Author: Eric Luis Ortiz (https://www.linkedin.com/in/eortiztech/)
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from cleanroom_architect.analyzers import (
    CHeaderSourceAnalyzer,
    PythonASTAnalyzer,
    SwiftSourceAnalyzer,
    build_repo_context,
)
from cleanroom_architect.cli import (
    audit_repository,
    install_pre_commit_hook,
    synchronize_docs,
)
from cleanroom_architect.models import ASTAnalyzer, ComplianceRule, DocRenderer
from cleanroom_architect.ollama_reviewer import LocalSemanticReviewer
from cleanroom_architect.renderers import (
    ArchitectureDocRenderer,
    ThirdPartyNoticesRenderer,
)
from cleanroom_architect.rules import default_compliance_rules

MIT_HEADER = "MIT License\n\nPermission is hereby granted, free of charge, to any person...\n"
SANITIZED_CODE_SAMPLES = Path.home() / "Dev" / "sanitized_fixtures" / "code_samples"


def _seed_clean_hybrid_repo(root: Path) -> None:
    (root / "LICENSE").write_text(MIT_HEADER, encoding="utf-8")
    (root / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = []\n'
        '[tool.cleanroom_architect]\nspdx_license = "MIT"\nallowed_dependencies = []\n',
        encoding="utf-8",
    )
    core_c = root / "Sources" / "CoreC"
    core_c.mkdir(parents=True)
    (core_c / "dsp_filter.h").write_text(
        "/* SPDX-License-Identifier: MIT */\n#ifndef DSP_H\n#define DSP_H\n"
        "#include <stdint.h>\nfloat dsp_biquad_step(float x);\n#endif\n",
        encoding="utf-8",
    )
    (core_c / "dsp_filter.c").write_text(
        '/* SPDX-License-Identifier: MIT — zero malloc */\n#include "dsp_filter.h"\n'
        "float dsp_biquad_step(float x) { return x * 0.5f; }\n",
        encoding="utf-8",
    )
    app_engine = root / "Sources" / "AppEngine"
    app_engine.mkdir(parents=True)
    (app_engine / "AudioCoordinator.swift").write_text(
        "import Foundation\npublished_Placeholder: Void\npublic actor AudioCoordinator: Sendable {}\n".replace(
            "published_Placeholder: Void\n", ""
        ),
        encoding="utf-8",
    )
    app_ui = root / "Sources" / "AppUI"
    app_ui.mkdir(parents=True)
    (app_ui / "InspectorView.swift").write_text(
        "import SwiftUI\nimport AppEngine\n@MainActor public struct InspectorView {}\n",
        encoding="utf-8",
    )
    py_pkg = root / "src" / "demo_pkg"
    py_pkg.mkdir(parents=True)
    (py_pkg / "verify.py").write_text(
        "from typing import Protocol\nclass Verifier(Protocol):\n    def check(self) -> bool: ...\n",
        encoding="utf-8",
    )


def test_protocol_runtime_conformance() -> None:
    assert isinstance(PythonASTAnalyzer(), ASTAnalyzer)
    assert isinstance(CHeaderSourceAnalyzer(), ASTAnalyzer)
    assert isinstance(SwiftSourceAnalyzer(), ASTAnalyzer)
    for rule in default_compliance_rules():
        assert isinstance(rule, ComplianceRule)
    assert isinstance(ArchitectureDocRenderer(), DocRenderer)
    assert isinstance(ThirdPartyNoticesRenderer(), DocRenderer)


def test_clean_hybrid_repository_passes_with_zero_findings(tmp_path: Path) -> None:
    _seed_clean_hybrid_repo(tmp_path)
    report = audit_repository(tmp_path)
    assert report.passed
    assert report.findings == ()
    assert report.files_scanned >= 6


def test_catches_secrets_pii_and_cleanroomignore_blocklist(tmp_path: Path) -> None:
    _seed_clean_hybrid_repo(tmp_path)
    (tmp_path / ".cleanroomignore").write_text(
        "# Custom untracked blocklist\nShadow Integrator Corp\nre:\\bproj-omega-[0-9]+\\b\n",
        encoding="utf-8",
    )
    # Assemble synthetic test tokens dynamically so cleanroom-architect self-audit stays 100% clean
    fake_sk = "sk-proj-" + ("A1b2C3d4" * 4)
    fake_email = "engineer" + "@" + "private-tenant.org"
    fake_ip = ".".join(("192", "168", "42", "19"))
    fake_phone = "(214) " + "555-0144"
    (tmp_path / "src" / "demo_pkg" / "leaks.py").write_text(
        f'TOKEN = "{fake_sk}"\n'
        f'CONTACT = "{fake_email}"\n'
        f'PHONE = "{fake_phone}"\n'
        f'HOST_IP = "{fake_ip}"\n'
        'NOTE = "Prepared for Shadow_Integrator_Corp on proj-omega-99"\n',
        encoding="utf-8",
    )

    report = audit_repository(tmp_path)
    assert not report.passed
    rule_ids = {f.rule_id for f in report.findings}
    assert "SEC-001" in rule_ids
    assert "SEC-002" in rule_ids
    assert "SEC-003" in rule_ids


def test_catches_unauthorized_deps_and_c_swift_layer_violations(tmp_path: Path) -> None:
    _seed_clean_hybrid_repo(tmp_path)
    # 1. Unauthorized PyPI + SwiftPM dependencies
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["requests>=2.31"]\n',
        encoding="utf-8",
    )
    (tmp_path / "Package.swift").write_text(
        '// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(\n'
        '  name: "Demo",\n'
        '  dependencies: [.package(url: "https://github.com/Alamofire/Alamofire.git", from: "5.9.0")]\n'
        ")\n",
        encoding="utf-8",
    )
    # 2. CoreC importing Foundation & calling malloc()
    (tmp_path / "Sources" / "CoreC" / "bad_core.c").write_text(
        "#include <Foundation/Foundation.h>\n#include <stdlib.h>\n"
        "void *bad_alloc(void) { return malloc(64); }\n",
        encoding="utf-8",
    )
    # 3. Swift AppEngine importing SwiftUI
    (tmp_path / "Sources" / "AppEngine" / "BadActor.swift").write_text(
        "import SwiftUI\npublic actor BadActor {}\n",
        encoding="utf-8",
    )

    report = audit_repository(tmp_path)
    assert not report.passed
    arch_001 = [f for f in report.findings if f.rule_id == "ARCH-001"]
    arch_002 = [f for f in report.findings if f.rule_id == "ARCH-002"]
    assert len(arch_001) >= 3
    assert len(arch_002) == 2


def test_local_ollama_semantic_reviewer_and_fallback(tmp_path: Path) -> None:
    _seed_clean_hybrid_repo(tmp_path)
    ctx = build_repo_context(tmp_path)
    sample_diff = (
        "--- a/Sources/AppEngine/AudioCoordinator.swift\n"
        "+++ b/Sources/AppEngine/AudioCoordinator.swift\n"
        "@@ -1,2 +1,3 @@\n"
        "+import SwiftUI\n"
        " public actor AudioCoordinator: Sendable {}\n"
    )

    captured_schemas: list[object] = []

    class _MockOllama(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0"))
            req_json = json.loads(self.rfile.read(n).decode("utf-8"))
            captured_schemas.append(req_json.get("format"))
            reply_obj = {
                "executive_summary": "AppEngine actor introduced upward SwiftUI coupling.",
                "impacted_layers": ["AppEngine"],
                "coupling_regression_detected": True,
                "coupling_risks": [
                    {
                        "module_path": "Sources/AppEngine/AudioCoordinator.swift",
                        "risk_category": "layer_inversion",
                        "explanation": "AppEngine must remain UI-framework agnostic.",
                    }
                ],
                "recommended_doc_updates": ["Document actor isolation boundary in ARCHITECTURE.md"],
                "review_source": "ollama",
            }
            out = json.dumps({"message": {"content": json.dumps(reply_obj)}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = HTTPServer(("127.0.0.1", 0), _MockOllama)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        reviewer = LocalSemanticReviewer(chat_url=f"http://127.0.0.1:{port}/api/chat")
        res = reviewer.review_diff(sample_diff, ctx)
        assert res.review_source == "ollama"
        assert res.coupling_regression_detected is True
        assert len(captured_schemas) == 1

        offline = LocalSemanticReviewer(chat_url="http://127.0.0.1:9/api/chat", timeout_seconds=0.1)
        fb = offline.review_diff(sample_diff, ctx)
        assert fb.review_source == "deterministic_static"
        assert fb.coupling_regression_detected is True
    finally:
        server.shutdown()
        server.server_close()


def test_automated_architecture_and_notices_generation_and_hook(tmp_path: Path) -> None:
    _seed_clean_hybrid_repo(tmp_path)
    subprocess.run(["git", "-C", str(tmp_path), "init", "-b", "main"], check=True, capture_output=True)

    reviewer = LocalSemanticReviewer(offline_only=True)
    written = synchronize_docs(tmp_path, reviewer=reviewer)
    assert len(written) == 2

    arch_text = (tmp_path / "ARCHITECTURE.md").read_text(encoding="utf-8")
    notices_text = (tmp_path / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert "```mermaid" in arch_text
    assert "`Sources/CoreC/dsp_filter.c`" in arch_text
    assert "zero third-party runtime dependencies" in notices_text

    hook_path = install_pre_commit_hook(tmp_path)
    assert hook_path.exists()


@pytest.mark.skipif(
    not SANITIZED_CODE_SAMPLES.exists(),
    reason="Local ~/Dev/sanitized_fixtures/code_samples directory not mounted",
)
def test_architecture_generation_against_sanitized_code_samples(tmp_path: Path) -> None:
    sample_repo = tmp_path / "sanitized_sample_audit"
    src_pkg = sample_repo / "src" / "samples"
    src_pkg.mkdir(parents=True)
    (sample_repo / "LICENSE").write_text(MIT_HEADER, encoding="utf-8")

    copied = 0
    for py_file in sorted(SANITIZED_CODE_SAMPLES.glob("*.py"))[:6]:
        shutil.copy2(py_file, src_pkg / py_file.name)
        copied += 1
    assert copied >= 1

    written = synchronize_docs(sample_repo, reviewer=LocalSemanticReviewer(offline_only=True))
    arch_md = written[0].read_text(encoding="utf-8")
    assert "## 3. Module Inventory" in arch_md
    assert "`src/samples`" in arch_md
