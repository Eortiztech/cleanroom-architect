"""Deterministic ComplianceRule implementations for architecture, dependencies, PII, and SPDX.

All default patterns are strictly generic (zero hardcoded employer, client, or
personal names). Repository-specific blocklists load dynamically from `.cleanroomignore`.

Author: Eric Luis Ortiz (https://www.linkedin.com/in/eortiztech/)
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Final

from cleanroom_architect.analyzers import normalize_dep_name
from cleanroom_architect.models import (
    ComplianceRule,
    Finding,
    LanguageKind,
    RepoAuditContext,
    Severity,
)

APPLE_FRAMEWORK_PREFIXES: Final[tuple[str, ...]] = (
    "Foundation/",
    "AppKit/",
    "UIKit/",
    "SwiftUI/",
    "Metal/",
    "CoreAudio/",
    "AVFoundation/",
    "objc/",
    "objc-import:",
)

_RE_PEM_KEY: Final[re.Pattern[str]] = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
)
_RE_API_TOKENS: Final[re.Pattern[str]] = re.compile(
    r"\b(?:"
    r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{12,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{32,}"
    r")\b"
)
_RE_HARDCODED_SECRET: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b(?:api[_-]?key|client[_-]?secret|private[_-]?key|auth[_-]?token|password)"
    r"\s*[:=]\s*['\"](?!\[REDACTED)[^'\"\s]{8,}['\"]"
)

_RE_EMAIL: Final[re.Pattern[str]] = re.compile(
    r"(?i)\b([a-z0-9._%+-]+)@([a-z0-9.-]+\.[a-z]{2,24})\b"
)
_SAFE_EMAIL_DOMAINS: Final[frozenset[str]] = frozenset(
    {
        "example.com",
        "example.org",
        "example.net",
        "example.invalid",
        "cleanroom.invalid",
        "users.noreply.github.com",
    }
)
_RE_PHONE: Final[re.Pattern[str]] = re.compile(
    r"(?<![\d.])(?:\+?1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\b\d{3}[-.\s])\d{3}[-.\s]\d{4}\b"
)
_RE_LOCAL_PATH: Final[re.Pattern[str]] = re.compile(
    r"/(?:Users|home|Volumes)/[A-Za-z0-9._-]{2,}/"
)
_RE_RFC1918: Final[re.Pattern[str]] = re.compile(
    r"(?<![\d.])\b(?:"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r")\b(?![\d.])"
)


class LayerBoundaryRule:
    """Enforces CoreC purity and unidirectional Swift layer boundaries (ARCH-001)."""

    @property
    def rule_id(self) -> str:
        return "ARCH-001"

    def evaluate(self, context: RepoAuditContext) -> Sequence[Finding]:
        findings: list[Finding] = []
        policy = context.policy

        for mod in context.modules:
            if mod.language == LanguageKind.C and mod.layer == "CoreC":
                if policy.enforce_corec_zero_apple_imports:
                    for inc in mod.imports:
                        if inc.startswith(APPLE_FRAMEWORK_PREFIXES):
                            findings.append(
                                Finding(
                                    rule_id=self.rule_id,
                                    severity=Severity.ERROR,
                                    relative_path=mod.relative_path,
                                    line_number=1,
                                    message=f"Forbidden Apple/ObjC import '{inc}' inside pure C CoreC layer.",
                                    remediation="Keep Sources/CoreC strictly ISO C17/C23 with zero Apple framework headers.",
                                )
                            )
                if policy.enforce_corec_zero_heap_alloc and mod.relative_path.endswith(".c"):
                    for alloc_fn in mod.heap_alloc_calls:
                        findings.append(
                            Finding(
                                rule_id=self.rule_id,
                                severity=Severity.ERROR,
                                relative_path=mod.relative_path,
                                line_number=1,
                                message=f"Dynamic heap call '{alloc_fn}()' inside real-time CoreC unit.",
                                remediation="Pre-allocate caller-owned memory arenas during initialization.",
                            )
                        )

            if mod.language == LanguageKind.SWIFT and policy.enforce_swift_layer_direction:
                if mod.layer == "AppEngine" and ("AppUI" in mod.imports or "SwiftUI" in mod.imports):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.ERROR,
                            relative_path=mod.relative_path,
                            line_number=1,
                            message="Upward dependency inversion: AppEngine imports UI layer (AppUI/SwiftUI).",
                            remediation="Enforce unidirectional flow: AppUI -> AppEngine -> ComputeMetal & CoreC.",
                        )
                    )
                if mod.layer == "ComputeMetal" and any(
                    bad in mod.imports for bad in ("AppEngine", "AppUI", "SwiftUI")
                ):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.ERROR,
                            relative_path=mod.relative_path,
                            line_number=1,
                            message="Upward dependency inversion: ComputeMetal imports application/UI layer.",
                            remediation="Isolate ComputeMetal to Metal, simd, Foundation, and shared C shader headers.",
                        )
                    )

        return findings


class DependencyWhitelistRule:
    """Enforces zero unauthorized third-party dependencies in manifests (ARCH-002)."""

    @property
    def rule_id(self) -> str:
        return "ARCH-002"

    def evaluate(self, context: RepoAuditContext) -> Sequence[Finding]:
        findings: list[Finding] = []
        allowed = context.policy.allowed_dependencies

        for dep in context.dependencies:
            norm = normalize_dep_name(dep.name)
            if norm not in allowed:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=Severity.ERROR,
                        relative_path=dep.source_manifest,
                        line_number=1,
                        message=(
                            f"Unauthorized third-party {dep.ecosystem} dependency "
                            f"'{dep.name}' ({dep.version_spec})."
                        ),
                        remediation=(
                            "Remove the dependency or document an ADR and add it to "
                            "[tool.cleanroom_architect].allowed_dependencies."
                        ),
                    )
                )
        return findings


class SecretLeakRule:
    """Detects hardcoded API keys, tokens, PEM blocks, and credentials (SEC-001)."""

    @property
    def rule_id(self) -> str:
        return "SEC-001"

    def evaluate(self, context: RepoAuditContext) -> Sequence[Finding]:
        findings: list[Finding] = []
        for rel_path, text in context.raw_files.items():
            for lineno, line in enumerate(text.splitlines(), start=1):
                if "cleanroom: allow-fixture" in line:
                    continue
                if _RE_PEM_KEY.search(line) or _RE_API_TOKENS.search(line) or _RE_HARDCODED_SECRET.search(line):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.ERROR,
                            relative_path=rel_path,
                            line_number=lineno,
                            message="Potential credential, API token, or private key material detected.",
                            remediation="Load secrets exclusively from environment variables or OS keychain.",
                        )
                    )
        return findings


class GenericPIILeakRule:
    """Detects generic PII, local filesystem user paths, and RFC1918 IPs (SEC-002)."""

    @property
    def rule_id(self) -> str:
        return "SEC-002"

    def evaluate(self, context: RepoAuditContext) -> Sequence[Finding]:
        findings: list[Finding] = []
        for rel_path, text in context.raw_files.items():
            for lineno, line in enumerate(text.splitlines(), start=1):
                if "cleanroom: allow-fixture" in line:
                    continue
                for email_match in _RE_EMAIL.finditer(line):
                    domain = email_match.group(2).lower()
                    if domain not in _SAFE_EMAIL_DOMAINS and not domain.endswith(".invalid"):
                        findings.append(
                            Finding(
                                rule_id=self.rule_id,
                                severity=Severity.ERROR,
                                relative_path=rel_path,
                                line_number=lineno,
                                message=f"Non-sanitized email domain '{domain}' detected.",
                                remediation="Replace with RFC 2606 example.com/.invalid or noreply address.",
                            )
                        )
                if _RE_PHONE.search(line):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.ERROR,
                            relative_path=rel_path,
                            line_number=lineno,
                            message="Phone number pattern detected.",
                            remediation="Strip personal/corporate telephone numbers from public files.",
                        )
                    )
                if _RE_LOCAL_PATH.search(line):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.ERROR,
                            relative_path=rel_path,
                            line_number=lineno,
                            message="Hardcoded local user or mounted volume path detected.",
                            remediation="Use relative paths, `~`, or `Path.home()` instead of host-specific paths.",
                        )
                    )
                if _RE_RFC1918.search(line):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.ERROR,
                            relative_path=rel_path,
                            line_number=lineno,
                            message="Private RFC1918 IPv4 address detected.",
                            remediation="Use RFC 5737 documentation subnet addresses (e.g., 192.0.2.10).",
                        )
                    )
        return findings


class CustomBlocklistRule:
    """Evaluates untracked `.cleanroomignore` organization/trademark patterns (SEC-003)."""

    @property
    def rule_id(self) -> str:
        return "SEC-003"

    def evaluate(self, context: RepoAuditContext) -> Sequence[Finding]:
        terms = context.policy.custom_blocklist_terms
        if not terms:
            return ()

        compiled: list[tuple[str, re.Pattern[str]]] = []
        for entry in terms:
            if entry.startswith("re:"):
                raw_pat = entry[3:].strip()
                compiled.append((entry, re.compile(raw_pat, re.IGNORECASE)))
            else:
                escaped = re.escape(entry)
                sep_tolerant = escaped.replace(r"\ ", r"[\s_-]*")
                compiled.append((entry, re.compile(sep_tolerant, re.IGNORECASE)))

        findings: list[Finding] = []
        for rel_path, text in context.raw_files.items():
            for label, pattern in compiled:
                if pattern.search(rel_path):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=Severity.ERROR,
                            relative_path=rel_path,
                            line_number=0,
                            message="Filename matches restricted .cleanroomignore pattern.",
                            remediation="Rename file using generic cleanroom domain terminology.",
                        )
                    )
            for lineno, line in enumerate(text.splitlines(), start=1):
                for _label, pattern in compiled:
                    if pattern.search(line):
                        findings.append(
                            Finding(
                                rule_id=self.rule_id,
                                severity=Severity.ERROR,
                                relative_path=rel_path,
                                line_number=lineno,
                                message="Line matches restricted .cleanroomignore blocklist pattern.",
                                remediation="Replace restricted entity/trademark with generic cleanroom token.",
                            )
                        )
        return findings


class SpdxLicenseRule:
    """Verifies repository LICENSE presence and SPDX policy conformance (SPDX-001)."""

    @property
    def rule_id(self) -> str:
        return "SPDX-001"

    def evaluate(self, context: RepoAuditContext) -> Sequence[Finding]:
        if not context.has_license_file:
            return (
                Finding(
                    rule_id=self.rule_id,
                    severity=Severity.ERROR,
                    relative_path="LICENSE",
                    line_number=0,
                    message="Missing root LICENSE file.",
                    remediation=f"Add a root LICENSE file matching SPDX '{context.policy.required_spdx}'.",
                ),
            )
        if (
            context.policy.required_spdx
            and context.detected_root_spdx != context.policy.required_spdx
        ):
            return (
                Finding(
                    rule_id=self.rule_id,
                    severity=Severity.WARNING,
                    relative_path="LICENSE",
                    line_number=1,
                    message=(
                        f"Detected root license '{context.detected_root_spdx}' differs from "
                        f"configured SPDX '{context.policy.required_spdx}'."
                    ),
                    remediation="Align LICENSE text and [tool.cleanroom_architect].spdx_license.",
                ),
            )
        return ()


def default_compliance_rules() -> tuple[ComplianceRule, ...]:
    """Return standard deterministic compliance rule suite."""
    return (
        LayerBoundaryRule(),
        DependencyWhitelistRule(),
        SecretLeakRule(),
        GenericPIILeakRule(),
        CustomBlocklistRule(),
        SpdxLicenseRule(),
    )
